"""validator.py testleri: basit kontrol sadece durum koduna bakar. VAmPI gerekmez."""

import pytest

from authz_tester.executor import Outcome
from authz_tester.openapi import Operation
from authz_tester.policy import Access, Rule
from authz_tester.scenarios import ActorRole, Scenario
from authz_tester.validator import Verdict, judge_by_status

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
