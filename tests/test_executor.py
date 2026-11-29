"""executor.py testleri. Zafiyetli VAmPI'ye (5000) istek atar; çalışmıyorsa testler atlanır."""

from pathlib import Path

import httpx

from authz_tester.executor import run_scenario
from authz_tester.openapi import load_operations
from authz_tester.policy import Policy, load_policy
from authz_tester.scenarios import ActorRole, Scenario, generate_scenarios

POLICY_PATH = Path(__file__).parent.parent / "policies" / "vampi.yaml"


def _policy() -> Policy:
    return load_policy(POLICY_PATH)


def _scenario(policy: Policy, operation_key: str, actor: ActorRole) -> Scenario:
    scenarios = generate_scenarios(policy, load_operations(policy.target.openapi))
    return next(s for s in scenarios if s.operation.key == operation_key and s.actor is actor)


def test_collects_bola_evidence(client: httpx.Client) -> None:
    policy = _policy()
    outcome = run_scenario(policy, _scenario(policy, "GET /books/v1/{book_title}", ActorRole.OTHER), client)
    assert outcome.error is None
    assert outcome.status_code == 200
    # Bob'un yanıtında Alice'in kitabının sırrı var: BOLA'nın kanıtı.
    assert outcome.sensitive == "alice-gizli-sir"
    assert outcome.sensitive in outcome.body


def test_verify_sees_that_bob_changed_alices_password(client: httpx.Client) -> None:
    policy = _policy()
    outcome = run_scenario(policy, _scenario(policy, "PUT /users/v1/{username}/password", ActorRole.OTHER), client)
    assert outcome.error is None
    assert outcome.status_code == 204
    assert outcome.verify_changed is True


def test_verify_sees_that_bob_did_not_change_alices_email(client: httpx.Client) -> None:
    # VAmPI e-postayı URL'deki kullanıcıya değil token sahibine yazıyor: 204 döner ama Alice'inki değişmez.
    policy = _policy()
    outcome = run_scenario(policy, _scenario(policy, "PUT /users/v1/{username}/email", ActorRole.OTHER), client)
    assert outcome.status_code == 204
    assert outcome.verify_changed is False


def test_anonymous_request_is_sent_without_token(client: httpx.Client) -> None:
    policy = _policy()
    outcome = run_scenario(policy, _scenario(policy, "GET /me", ActorRole.ANONYMOUS), client)
    assert outcome.status_code == 401


def test_failed_login_is_reported_as_error_not_as_denial(client: httpx.Client) -> None:
    policy = _policy()
    # Alice'i kaydetmezsek giriş yapamaz; bu durum "reddedildi" diye değil, hata olarak bildirilmeli.
    policy.users["alice"] = policy.users["alice"].model_copy(update={"needs_registration": False})
    outcome = run_scenario(policy, _scenario(policy, "GET /books/v1/{book_title}", ActorRole.OTHER), client)
    assert outcome.status_code is None
    assert outcome.error is not None and "Login failed for alice" in outcome.error
