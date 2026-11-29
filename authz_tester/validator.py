"""Senaryoların sonucuna karar verir.

Şimdilik sadece durum koduna bakan basit kontrol var (Aşama 4). Aşama 5'te verify, sızıntı ve
temel senaryo kontrolü eklenecek. Basit kontrol yine de kalacak: değerlendirmede tam doğrulamayla
karşılaştırmak için.
"""

from dataclasses import dataclass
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
    scenario = outcome.scenario
    if scenario.expect_allowed is None:
        return Judgement(outcome, Verdict.SKIPPED, scenario.rule.reason or "")
    if outcome.error is not None or outcome.status_code is None:
        # Test yapılamadı; bunu "reddedildi" saymak yanlış negatife yol açar.
        return Judgement(outcome, Verdict.INCONCLUSIVE, f"{outcome.error or 'yanıt yok'} ({outcome.attempts} deneme)")
    status = outcome.status_code
    if status >= 500:
        # Sunucu hata verdi: isteği ne kabul etti ne reddetti, yetki kararı yok.
        return Judgement(outcome, Verdict.INCONCLUSIVE, f"sunucu hatası ({status}), {outcome.attempts} deneme")
    if scenario.expect_allowed:
        if 200 <= status < 300:
            return Judgement(outcome, Verdict.PASS, f"izinli erişim çalıştı ({status})")
        return Judgement(outcome, Verdict.FAIL, f"izinli erişim reddedildi ({status})")
    if status in denied_status:
        return Judgement(outcome, Verdict.PASS, f"reddedildi ({status})")
    return Judgement(outcome, Verdict.FAIL, f"yasak erişim kabul edildi ({status})")
