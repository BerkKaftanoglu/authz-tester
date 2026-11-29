"""validator.py testleri: basit kontrol ve tam doğrulama. VAmPI gerekmez."""

import pytest

from authz_tester.executor import Outcome
from authz_tester.openapi import Operation
from authz_tester.policy import Access, Rule
from authz_tester.scenarios import ActorRole, Scenario
from authz_tester.validator import Verdict, judge_by_status, judge_full

DENIED = [401, 403, 404]
OPERATION = Operation("GET", "/me", requires_auth=True)
RULE = Rule(access=Access.AUTHENTICATED)


def _outcome(expect_allowed: bool, status: int | None = None, error: str | None = None) -> Outcome:
    actor = ActorRole.OWNER if expect_allowed else ActorRole.ANONYMOUS
    scenario = Scenario(OPERATION, RULE, actor, None, expect_allowed)
    return Outcome(scenario, status_code=status, error=error)


@pytest.mark.parametrize(
    ("expect_allowed", "status", "verdict"),
    [
        (False, 401, Verdict.PASS),          # yasak istek reddedildi
        (False, 404, Verdict.PASS),          # 404 de ret sayılır
        (False, 200, Verdict.FAIL),          # yasak istek kabul edildi
        (False, 204, Verdict.FAIL),
        (True, 200, Verdict.PASS),           # izinli istek çalıştı
        (True, 403, Verdict.FAIL),           # izinli istek reddedildi: bu da bir hata
        (True, 500, Verdict.INCONCLUSIVE),   # sunucu hatası yetki kararı değildir
        (False, 500, Verdict.INCONCLUSIVE),
    ],
)
def test_judge_by_status(expect_allowed: bool, status: int, verdict: Verdict) -> None:
    assert judge_by_status(_outcome(expect_allowed, status), DENIED).verdict is verdict


def test_setup_error_is_inconclusive_not_denied() -> None:
    # Giriş yapılamadıysa test yapılmamıştır; bunu "reddedildi" saymak yanlış negatif olurdu.
    judgement = judge_by_status(_outcome(False, error="Hazırlık başarısız: Login failed"), DENIED)
    assert judgement.verdict is Verdict.INCONCLUSIVE


def test_skip_rule_is_skipped() -> None:
    rule = Rule(access=Access.SKIP, reason="test dışı")
    outcome = Outcome(Scenario(OPERATION, rule, None, None, None))
    judgement = judge_by_status(outcome, DENIED)
    assert judgement.verdict is Verdict.SKIPPED
    assert judgement.reason == "test dışı"


# --- Tam doğrulama ---

OWNER_RULE = Rule(access=Access.OWNER, resource="user")
PASSWORD = Operation("PUT", "/users/v1/{username}/password", requires_auth=True)


def _owner_outcome(actor: ActorRole, status: int, **evidence: object) -> Outcome:
    scenario = Scenario(PASSWORD, OWNER_RULE, actor, None, actor is ActorRole.OWNER)
    return Outcome(scenario, status_code=status, **evidence)


def _full(*outcomes: Outcome) -> list[Verdict]:
    return [j.verdict for j in judge_full(list(outcomes), DENIED)]


def test_full_trusts_side_effect_over_status_code() -> None:
    # VAmPI'nin iki sürümü de 204 dönüyor; fark sadece sahibin kaydının değişip değişmediğinde.
    owner = _owner_outcome(ActorRole.OWNER, 204, verify_changed=True)
    changed = _owner_outcome(ActorRole.OTHER, 204, verify_changed=True)
    unchanged = _owner_outcome(ActorRole.OTHER, 204, verify_changed=False)
    assert _full(owner, changed) == [Verdict.PASS, Verdict.FAIL]
    assert _full(owner, unchanged) == [Verdict.PASS, Verdict.PASS]
    # Basit kontrol ise ikisine de aynı kararı verir.
    assert judge_by_status(unchanged, DENIED).verdict is Verdict.FAIL


def test_full_detects_leak_even_without_verify() -> None:
    owner = _owner_outcome(ActorRole.OWNER, 200)
    leaked = _owner_outcome(ActorRole.OTHER, 404, body='{"secret": "alice-gizli-sir"}', sensitive="alice-gizli-sir")
    assert _full(owner, leaked) == [Verdict.PASS, Verdict.FAIL]


def test_full_unexpected_status_is_inconclusive() -> None:
    owner = _owner_outcome(ActorRole.OWNER, 200)
    assert _full(owner, _owner_outcome(ActorRole.OTHER, 400)) == [Verdict.PASS, Verdict.INCONCLUSIVE]


def test_full_allowed_request_whose_change_is_invisible_is_inconclusive() -> None:
    # Sahip kendi parolasını değiştirdi ama doğrulama göremedi: doğrulama adımı çalışmıyor demektir.
    assert _full(_owner_outcome(ActorRole.OWNER, 204, verify_changed=False)) == [Verdict.INCONCLUSIVE]


def test_baseline_failure_makes_denials_inconclusive_but_keeps_failures() -> None:
    owner = _owner_outcome(ActorRole.OWNER, 403)        # sahip bile erişemedi
    denied = _owner_outcome(ActorRole.ANONYMOUS, 401)   # bu ret artık bir şey kanıtlamaz
    granted = _owner_outcome(ActorRole.OTHER, 200)      # ama yanlış kişiye erişim verilmesi yine bulgudur
    assert _full(owner, denied, granted) == [Verdict.FAIL, Verdict.INCONCLUSIVE, Verdict.FAIL]
