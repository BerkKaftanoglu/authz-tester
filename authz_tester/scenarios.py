"""Kural dosyasından senaryolar üretir: her kural için kim istek atacak ve sonuç ne olmalı."""

from dataclasses import dataclass
from enum import StrEnum

from authz_tester.openapi import Operation
from authz_tester.policy import Access, Policy, Rule


class ActorRole(StrEnum):
    OWNER = "owner"          # kaynağın sahibi
    OTHER = "other"          # aynı roldeki başka kullanıcı
    ADMIN = "admin"          # yönetici
    ANONYMOUS = "anonymous"  # oturumsuz istek


# Her erişim seviyesinde isteği kabul edilmesi gereken aktörler; geri kalanların reddedilmesi gerekir.
ALLOWED_ACTORS: dict[Access, set[ActorRole]] = {
    Access.PUBLIC: {ActorRole.OWNER, ActorRole.OTHER, ActorRole.ADMIN, ActorRole.ANONYMOUS},
    Access.AUTHENTICATED: {ActorRole.OWNER, ActorRole.OTHER, ActorRole.ADMIN},
    Access.OWNER: {ActorRole.OWNER},
    Access.ADMIN: {ActorRole.ADMIN},
}


@dataclass(frozen=True)
class Scenario:
    """Tek bir test: bir aktör bir işlemi çağırır ve sonucun kabul ya da ret olması beklenir."""

    operation: Operation
    rule: Rule
    actor: ActorRole | None     # None: kural "skip", istek atılmaz
    user: str | None            # isteği atan kullanıcı; oturumsuz istekte None
    expect_allowed: bool | None  # None: kural "skip"


def generate_scenarios(policy: Policy, operations: list[Operation]) -> list[Scenario]:
    """OpenAPI sırasıyla, kuralı olan her işlem için senaryoları üretir."""
    scenarios = []
    for operation in operations:
        rule = policy.rules.get(operation.key)
        if rule is None:
            continue  # kapsam kontrolü bunu ayrıca uyarı olarak bildirir
        if rule.access is Access.SKIP:
            scenarios.append(Scenario(operation, rule, None, None, None))
            continue
        for actor in ActorRole:
            user = _user_for(policy, actor)
            if actor is ActorRole.ADMIN and user is None:
                continue  # kural dosyasında yönetici yoksa bu senaryo üretilemez
            scenarios.append(Scenario(operation, rule, actor, user, actor in ALLOWED_ACTORS[rule.access]))
    return scenarios


def _user_for(policy: Policy, actor: ActorRole) -> str | None:
    if actor is ActorRole.OWNER:
        return policy.actors.owner
    if actor is ActorRole.OTHER:
        return policy.actors.other
    if actor is ActorRole.ADMIN:
        return policy.actors.admin
    return None
