"""Senaryoları gerçek isteklerle çalıştırır ve kanıt toplar; karar vermez.

Kanıt toplamak (bu modül) ile karar vermek (validator.py) bilerek ayrı: aynı çalıştırmanın
sonuçları hem basit kontrolle hem tam doğrulamayla değerlendirilebilsin.
"""

from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

import httpx

from authz_tester.policy import Policy, Rule
from authz_tester.scenarios import Scenario
from authz_tester.session import LoginError, RegistrationError, UserSession, register


class SetupError(Exception):
    """Senaryonun hazırlığı (veritabanını sıfırlama, kaynak oluşturma) başarısız oldu."""


@dataclass
class Outcome:
    """Bir senaryonun kanıtı: sunucu ne döndü, sahibin kaydı değişti mi, bir şey ters gitti mi."""

    scenario: Scenario
    status_code: int | None = None
    body: str = ""
    verify_changed: bool | None = None  # kuralda verify yoksa None
    error: str | None = None            # hazırlık ya da bağlantı hatası; o zaman test yapılamamıştır
    attempts: int = 1
    sensitive: str | None = None        # kaynağın gizli değeri; yasak bir yanıtta görünürse sızıntı var

    @property
    def needs_retry(self) -> bool:
        """Hazırlık başarısız olduysa ya da sunucu hata verdiyse (5xx) test yapılamamıştır."""
        return self.error is not None or (self.status_code is not None and self.status_code >= 500)


MAX_ATTEMPTS = 3


def run_scenarios(policy: Policy, scenarios: list[Scenario], client: httpx.Client) -> list[Outcome]:
    return [run_scenario(policy, scenario, client) for scenario in scenarios]


def run_scenario(policy: Policy, scenario: Scenario, client: httpx.Client) -> Outcome:
    """Senaryoyu temiz bir veritabanında çalıştırır.

    Hazırlık başarısız olursa ya da sunucu 5xx dönerse senaryo baştan, yeniden sıfırlanmış bir
    veritabanıyla tekrarlanır (VAmPI sıfırlarken rastgele kitap adları çakışıp 500 dönebiliyor).
    401, 403, 404 ve 2xx gibi gerçek kararlar asla tekrar denenmez.
    """
    for attempt in range(1, MAX_ATTEMPTS + 1):
        outcome = _run_once(policy, scenario, client)
        outcome.attempts = attempt
        if not outcome.needs_retry:
            break
    return outcome


def _run_once(policy: Policy, scenario: Scenario, client: httpx.Client) -> Outcome:
    if scenario.actor is None:
        return Outcome(scenario)
    rule = scenario.rule
    try:
        _reset(policy, client)
        sessions = _register_users(policy, client)
        owner_session = sessions[policy.actors.owner]
        # Sahibin oturumu istekten ÖNCE açılır. Sonraya kalırsa, isteğin kendisi (ör. sahibin parolasını
        # değiştiren zafiyet) girişi bozabilir ve doğrulama adımı yapılamaz.
        owner_session.auth_headers()
        resource_id = _prepare_resource(policy, rule, owner_session, client)
        headers = sessions[scenario.user].auth_headers() if scenario.user else {}
        response = _send(client, policy, rule, scenario.operation.key, rule.body, resource_id, headers)
        verify_changed = _verify(client, policy, rule, resource_id, owner_session)
    except (LoginError, RegistrationError, SetupError) as error:
        return Outcome(scenario, error=f"Hazırlık başarısız: {error}")
    except httpx.HTTPError as error:
        return Outcome(scenario, error=f"İstek başarısız: {type(error).__name__}: {error}")
    return Outcome(
        scenario,
        response.status_code,
        response.text,
        verify_changed,
        sensitive=_sensitive_value(policy, rule),
    )


def _sensitive_value(policy: Policy, rule: Rule) -> str | None:
    if rule.resource is None:
        return None
    sensitive = policy.resources[rule.resource].sensitive
    return _render(sensitive, policy.actors.owner) if sensitive is not None else None


def _reset(policy: Policy, client: httpx.Client) -> None:
    if policy.target.reset is None:
        return
    method, path = policy.target.reset.split(" ", 1)
    response = client.request(method, path)
    if not response.is_success:
        raise SetupError(f"{policy.target.reset} ile veritabanı sıfırlanamadı ({response.status_code})")


def _register_users(policy: Policy, client: httpx.Client) -> dict[str, UserSession]:
    """Kullanıcıları kaydeder ve her biri için bir oturum hazırlar. Giriş, oturum ilk kullanıldığında yapılır."""
    sessions = {}
    for name, user in policy.users.items():
        if user.needs_registration:
            email = user.email or f"{name}@example.com"
            register(client, name, user.password, email, operation=policy.auth.register_operation)
        sessions[name] = UserSession(
            client,
            name,
            user.password,
            token_max_age=policy.auth.token_max_age,
            login_operation=policy.auth.login_operation,
            token_field=policy.auth.token_field,
        )
    return sessions


def _prepare_resource(policy: Policy, rule: Rule, owner_session: UserSession, client: httpx.Client) -> str | None:
    """Kuralın kaynağını sahibinin adına oluşturur ve yoldaki parametreye yazılacak değeri döndürür."""
    if rule.resource is None:
        return None
    resource = policy.resources[rule.resource]
    owner = policy.actors.owner
    if resource.create is not None:
        method, path = resource.create.operation.split(" ", 1)
        body = _render(resource.create.body, owner)
        response = client.request(method, path, json=body, headers=owner_session.auth_headers())
        if not response.is_success:
            raise SetupError(f"{resource.create.operation} ile kaynak oluşturulamadı ({response.status_code})")
    return _render(resource.id, owner)


def _send(
    client: httpx.Client,
    policy: Policy,
    rule: Rule,
    operation_key: str,
    body: dict[str, Any] | None,
    resource_id: str | None,
    headers: dict[str, str],
) -> httpx.Response:
    method, path = operation_key.split(" ", 1)
    path = _fill_path(path, policy, rule, resource_id)
    json = _render(body, policy.actors.owner) if body is not None else None
    return client.request(method, path, json=json, headers=headers)


def _verify(
    client: httpx.Client, policy: Policy, rule: Rule, resource_id: str | None, owner_session: UserSession
) -> bool | None:
    """İstekten sonra sahibin kaydı gerçekten değişti mi? Kontrol isteği sahibin oturumuyla atılır."""
    if rule.verify is None:
        return None
    response = _send(
        client, policy, rule, rule.verify.operation, rule.verify.body, resource_id, owner_session.auth_headers()
    )
    return rule.verify.changed_if_contains in response.text


def _fill_path(path: str, policy: Policy, rule: Rule, resource_id: str | None) -> str:
    """Yoldaki {parametre} yerine kaynağın değerini yazar; değer URL'ye uygun biçimde kodlanır."""
    if rule.resource is None or resource_id is None:
        return path
    param = policy.resources[rule.resource].path_param
    return path.replace("{" + param + "}", quote(resource_id, safe=""))


def _render(value: Any, owner: str) -> Any:
    """{owner} yer tutucusunu sahibin kullanıcı adıyla değiştirir; sözlük ve listelerin içine de bakar."""
    if isinstance(value, str):
        return value.replace("{owner}", owner)
    if isinstance(value, dict):
        return {key: _render(item, owner) for key, item in value.items()}
    if isinstance(value, list):
        return [_render(item, owner) for item in value]
    return value
