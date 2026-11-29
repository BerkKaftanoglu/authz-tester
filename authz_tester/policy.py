"""Kural dosyasının (YAML) modelleri, doğrulaması ve OpenAPI ile kapsam kontrolü."""

import re
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Any, Literal
from urllib.parse import urlparse

import yaml
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, field_validator, model_validator

from authz_tester.openapi import Operation

LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
OPERATION_KEY = re.compile(r"^(GET|POST|PUT|PATCH|DELETE) /\S*$")


def _check_operation_key(value: str) -> str:
    if not OPERATION_KEY.match(value):
        raise ValueError(f"'{value}' geçerli bir işlem değil; 'METOT /yol' biçiminde olmalı, ör. 'GET /books/v1'")
    return value


# "GET /books/v1/{book_title}" biçimindeki işlem adı; biçimi pydantic kendiliğinden kontrol eder.
OperationKey = Annotated[str, AfterValidator(_check_operation_key)]


class StrictModel(BaseModel):
    # Bilinmeyen alanlar hata versin: "acess" gibi bir yazım hatası sessizce yok sayılmasın.
    model_config = ConfigDict(extra="forbid")


class Access(StrEnum):
    PUBLIC = "public"                # herkes, oturumsuz istek dahil
    AUTHENTICATED = "authenticated"  # giriş yapmış herkes
    OWNER = "owner"                  # sadece kaynağın sahibi
    ADMIN = "admin"                  # sadece yönetici
    SKIP = "skip"                    # test edilmez (sonuç: SKIPPED)


class Target(StrictModel):
    base_url: str
    openapi: Path
    reset: OperationKey | None = None

    @field_validator("base_url")
    @classmethod
    def only_localhost(cls, value: str) -> str:
        host = urlparse(value).hostname
        if host not in LOCAL_HOSTS:
            raise ValueError(f"Etik kural: araç yalnızca yerel laboratuvar hedeflerine (localhost) istek atar; '{host}' kabul edilmez")
        return value


class Auth(StrictModel):
    register_operation: OperationKey
    login_operation: OperationKey
    token_field: str = "auth_token"
    token_max_age: float = 50


class User(StrictModel):
    password: str = Field(repr=False)
    email: str | None = None
    role: Literal["user", "admin"] = "user"
    needs_registration: bool = True


class Actors(StrictModel):
    owner: str
    other: str
    admin: str | None = None


class ResourceCreate(StrictModel):
    operation: OperationKey
    body: dict[str, Any] = Field(default_factory=dict)


class Resource(StrictModel):
    path_param: str
    id: str
    create: ResourceCreate | None = None
    sensitive: str | None = None


class Verify(StrictModel):
    operation: OperationKey
    body: dict[str, Any] | None = None
    changed_if_contains: str


class Rule(StrictModel):
    access: Access
    resource: str | None = None
    body: dict[str, Any] | None = None
    verify: Verify | None = None
    reason: str | None = None

    @model_validator(mode="after")
    def check_required_fields(self) -> "Rule":
        if self.access is Access.OWNER and self.resource is None:
            raise ValueError("'owner' erişimi bir kaynak (resource) gerektirir; kimin sahibi olduğu bilinmeli")
        if self.access is Access.SKIP and not self.reason:
            raise ValueError("'skip' kuralı bir gerekçe (reason) gerektirir")
        return self


class Policy(StrictModel):
    target: Target
    auth: Auth
    denied_status: list[int] = Field(default_factory=lambda: [401, 403, 404])
    users: dict[str, User]
    actors: Actors
    resources: dict[str, Resource] = Field(default_factory=dict)
    rules: dict[OperationKey, Rule]

    @model_validator(mode="after")
    def check_references(self) -> "Policy":
        for role_name in ("owner", "other", "admin"):
            name = getattr(self.actors, role_name)
            if name is not None and name not in self.users:
                raise ValueError(f"actors.{role_name}: '{name}' adında bir kullanıcı (users) yok")
        if self.actors.owner == self.actors.other:
            raise ValueError("actors.owner ve actors.other farklı kullanıcılar olmalı")
        for role_name in ("owner", "other"):
            if self.users[getattr(self.actors, role_name)].role != "user":
                raise ValueError(f"actors.{role_name} rolü 'user' olan bir kullanıcı olmalı")
        if self.actors.admin is not None and self.users[self.actors.admin].role != "admin":
            raise ValueError("actors.admin rolü 'admin' olan bir kullanıcı olmalı")
        if self.actors.admin is None and any(r.access is Access.ADMIN for r in self.rules.values()):
            raise ValueError("'admin' erişimli kurallar var ama actors.admin tanımlı değil")
        for key, rule in self.rules.items():
            if rule.resource is not None and rule.resource not in self.resources:
                raise ValueError(f"{key}: '{rule.resource}' adında bir kaynak (resources) yok")
        return self


@dataclass
class CoverageReport:
    """Kural dosyasının OpenAPI ile karşılaştırılması."""

    missing: list[str]  # OpenAPI'de var, kuralı yok: uyarı (yeni endpoint test dışında kalmasın)
    errors: list[str]   # kural dosyası OpenAPI ile uyuşmuyor: hata


def load_policy(path: Path) -> Policy:
    """Kural dosyasını okur ve doğrular. OpenAPI yolu, kural dosyasının klasörüne göre çözülür."""
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    policy = Policy.model_validate(data)
    policy.target.openapi = (path.parent / policy.target.openapi).resolve()
    return policy


def check_coverage(policy: Policy, operations: list[Operation]) -> CoverageReport:
    """Her OpenAPI işleminin bir kuralı var mı, her kural gerçek bir işleme mi bağlı, kontrol eder."""
    by_key = {op.key: op for op in operations}
    missing = [op.key for op in operations if op.key not in policy.rules]
    errors: list[str] = []

    for key, rule in policy.rules.items():
        operation = by_key.get(key)
        if operation is None:
            errors.append(f"{key}: OpenAPI dosyasında böyle bir işlem yok")
            continue
        if rule.access is not Access.SKIP:
            errors.extend(_check_path_params(key, rule, operation, policy))
        if rule.verify is not None and rule.verify.operation not in by_key:
            errors.append(f"{key}: doğrulama işlemi '{rule.verify.operation}' OpenAPI dosyasında yok")

    referenced = [policy.auth.register_operation, policy.auth.login_operation, policy.target.reset]
    referenced += [r.create.operation for r in policy.resources.values() if r.create is not None]
    for key in referenced:
        if key is not None and key not in by_key:
            errors.append(f"'{key}' kural dosyasında kullanılıyor ama OpenAPI dosyasında yok")

    return CoverageReport(missing, errors)


def _check_path_params(key: str, rule: Rule, operation: Operation, policy: Policy) -> list[str]:
    params = operation.path_params
    if len(params) > 1:
        return [f"{key}: birden fazla yol parametresi henüz desteklenmiyor"]
    if not params:
        return []
    if rule.resource is None:
        return [f"{key}: yolda {{{params[0]}}} var; değerini bilmek için kurala bir kaynak (resource) ekle"]
    resource_param = policy.resources[rule.resource].path_param
    if resource_param != params[0]:
        return [f"{key}: '{rule.resource}' kaynağı {{{resource_param}}} parametresini dolduruyor ama yolda {{{params[0]}}} var"]
    return []
