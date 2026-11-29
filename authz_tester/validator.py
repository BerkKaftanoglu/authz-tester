"""Senaryoların sonucuna karar verir.

İki kontrol var:
- judge_by_status: basit kontrol, sadece durum koduna bakar.
- judge_full: tam doğrulama; durum koduna ek olarak sahibin kaydı değişti mi (verify), yanıtta gizli
  veri var mı (sensitive) ve sahibin kendi isteği çalıştı mı (temel senaryo kontrolü) diye bakar.
Basit kontrol, değerlendirmede tam doğrulamayla karşılaştırmak için duruyor.
"""

from dataclasses import dataclass, replace
from enum import StrEnum

from authz_tester.executor import Outcome


class Verdict(StrEnum):
    PASS = "PASS"
    FAIL = "FAIL"
    INCONCLUSIVE = "INCONCLUSIVE"
    SKIPPED = "SKIPPED"

    @property
    def label(self) -> str:
        return {"PASS": "GEÇTİ", "FAIL": "HATALI", "INCONCLUSIVE": "BELİRSİZ", "SKIPPED": "ATLANDI"}[self.value]


@dataclass(frozen=True)
class Judgement:
    outcome: Outcome
    verdict: Verdict
    reason: str


def judge_by_status(outcome: Outcome, denied_status: list[int]) -> Judgement:
    """Basit kontrol: sadece durum koduna bakar."""
    early = _judge_untestable(outcome)
    if early is not None:
        return early
    status = outcome.status_code
    if outcome.scenario.expect_allowed:
        if _is_success(status):
            return Judgement(outcome, Verdict.PASS, f"izinli erişim çalıştı ({status})")
        return Judgement(outcome, Verdict.FAIL, f"izinli erişim reddedildi ({status})")
    if status in denied_status:
        return Judgement(outcome, Verdict.PASS, f"reddedildi ({status})")
    return Judgement(outcome, Verdict.FAIL, f"yasak erişim kabul edildi ({status})")


def judge_full(outcomes: list[Outcome], denied_status: list[int]) -> list[Judgement]:
    """Tam doğrulama. Önce her senaryoya tek başına karar verir, sonra temel senaryo kontrolünü uygular."""
    judgements = [_judge_one_full(outcome, denied_status) for outcome in outcomes]
    return _apply_baseline_check(judgements)


def _judge_untestable(outcome: Outcome) -> Judgement | None:
    """Atlanan ya da yapılamayan testler için karar; test yapılabildiyse None."""
    if outcome.scenario.expect_allowed is None:
        return Judgement(outcome, Verdict.SKIPPED, outcome.scenario.rule.reason or "")
    if outcome.error is not None or outcome.status_code is None:
        # Test yapılamadı; bunu "reddedildi" saymak yanlış negatife yol açar.
        return Judgement(outcome, Verdict.INCONCLUSIVE, f"{outcome.error or 'yanıt yok'} ({outcome.attempts} deneme)")
    if outcome.status_code >= 500:
        # Sunucu hata verdi: isteği ne kabul etti ne reddetti, yetki kararı yok.
        return Judgement(outcome, Verdict.INCONCLUSIVE, f"sunucu hatası ({outcome.status_code}), {outcome.attempts} deneme")
    return None


def _judge_one_full(outcome: Outcome, denied_status: list[int]) -> Judgement:
    early = _judge_untestable(outcome)
    if early is not None:
        return early
    if outcome.scenario.expect_allowed:
        return _judge_allowed(outcome)
    return _judge_forbidden(outcome, denied_status)


def _judge_allowed(outcome: Outcome) -> Judgement:
    status = outcome.status_code
    if not _is_success(status):
        return Judgement(outcome, Verdict.FAIL, f"izinli erişim reddedildi ({status})")
    if outcome.verify_changed is False:
        # Sahip kendi kaydını değiştirdi ama doğrulama bunu göremedi: doğrulama adımının kendisi çalışmıyor.
        return Judgement(outcome, Verdict.INCONCLUSIVE, f"izinli istek çalıştı ({status}) ama doğrulama değişikliği göremedi")
    return Judgement(outcome, Verdict.PASS, f"izinli erişim çalıştı ({status})")


def _judge_forbidden(outcome: Outcome, denied_status: list[int]) -> Judgement:
    status = outcome.status_code
    # 1. Yan etki her şeyden önce gelir: durum kodu yanıltıcı olabilir (VAmPI'de iki sürüm de 204 dönüyor).
    if outcome.verify_changed is True:
        return Judgement(outcome, Verdict.FAIL, f"sahibin kaydı değişti ({status})")
    if outcome.verify_changed is False:
        if status in denied_status:
            return Judgement(outcome, Verdict.PASS, f"reddedildi ({status}), sahibin kaydı değişmedi")
        return Judgement(outcome, Verdict.PASS, f"sunucu {status} döndü ama sahibin kaydı değişmedi")
    # 2. Yanıtta sahibin gizli verisi varsa, durum kodu ne olursa olsun sızıntı vardır.
    if outcome.sensitive is not None and outcome.sensitive in outcome.body:
        return Judgement(outcome, Verdict.FAIL, f"yanıtta sahibin gizli verisi var ({status})")
    # 3. Geriye durum kodu kalır.
    if status in denied_status:
        return Judgement(outcome, Verdict.PASS, f"reddedildi ({status})")
    if _is_success(status):
        return Judgement(outcome, Verdict.FAIL, f"yasak erişim kabul edildi ({status})")
    # 400 gibi kodlar ne açık bir ret ne de kabul: karar verilemez.
    return Judgement(outcome, Verdict.INCONCLUSIVE, f"beklenmeyen durum kodu ({status}), ne kabul ne ret")


def _apply_baseline_check(judgements: list[Judgement]) -> list[Judgement]:
    """Temel senaryo kontrolü: bir kuralda izinli istek çalışmadıysa, aynı kuraldaki retler bir şey kanıtlamaz.

    Belki sistem herkesi reddediyordur. Bu yüzden o kuraldaki GEÇTİ sonuçlu yasak senaryolar BELİRSİZ olur.
    Yasak bir senaryonun HATALI sonucu ise değişmez: yanlış kişiye erişim verildiyse bu yine gerçek bir bulgudur.
    """
    baselines: dict[str, Judgement] = {}
    for judgement in judgements:
        scenario = judgement.outcome.scenario
        if scenario.expect_allowed:
            baselines.setdefault(scenario.operation.key, judgement)  # aktör sırasına göre ilk izinli senaryo

    checked = []
    for judgement in judgements:
        scenario = judgement.outcome.scenario
        baseline = baselines.get(scenario.operation.key)
        if (
            scenario.expect_allowed is False
            and judgement.verdict is Verdict.PASS
            and baseline is not None
            and baseline.verdict is not Verdict.PASS
        ):
            reason = f"temel senaryo ({baseline.outcome.scenario.actor}) çalışmadı; ret bir şey kanıtlamıyor"
            judgement = replace(judgement, verdict=Verdict.INCONCLUSIVE, reason=reason)
        checked.append(judgement)
    return checked


def _is_success(status: int | None) -> bool:
    return status is not None and 200 <= status < 300
