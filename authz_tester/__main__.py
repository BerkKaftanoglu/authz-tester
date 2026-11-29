"""`python -m authz_tester` komutunun giriş noktası.

Şimdilik basit bir çalıştırıcı (Aşama 4):

    python -m authz_tester KURAL_DOSYASI [HEDEF_ADRES]

HEDEF_ADRES verilirse kural dosyasındaki adresin yerine kullanılır; localhost kuralı yine geçerlidir.
Aşama 6'da typer ile gerçek bir komut satırı arayüzüne dönüşecek.
"""

import sys
from pathlib import Path

import httpx
from pydantic import ValidationError

from authz_tester.executor import run_scenarios
from authz_tester.openapi import load_operations
from authz_tester.policy import Policy, Target, check_coverage, load_policy
from authz_tester.scenarios import generate_scenarios
from authz_tester.validator import Judgement, Verdict, judge_by_status, judge_full


def main(argv: list[str]) -> int:
    if not 1 <= len(argv) <= 2:
        print("Kullanım: python -m authz_tester KURAL_DOSYASI [HEDEF_ADRES]")
        return 2
    try:
        policy = _load(argv)
    except (OSError, ValidationError) as error:
        print(f"HATA: kural dosyası yüklenemedi:\n{error}")
        return 2

    operations = load_operations(policy.target.openapi)
    coverage = check_coverage(policy, operations)
    for key in coverage.missing:
        print(f"UYARI: {key} için kural yok, test edilmeyecek")
    if coverage.errors:
        for error in coverage.errors:
            print(f"HATA: {error}")
        return 2

    scenarios = generate_scenarios(policy, operations)
    with httpx.Client(base_url=policy.target.base_url) as client:
        try:
            # Her senaryonun ayrı ayrı bağlanmayı denemesindense hedefe bir kez bakıyoruz.
            client.get("/")
        except httpx.HTTPError as error:
            print(f"HATA: {policy.target.base_url} adresine bağlanılamadı ({type(error).__name__}). VAmPI çalışıyor mu?")
            return 2
        print(f"Hedef: {policy.target.base_url}, {len(scenarios)} senaryo çalıştırılıyor...\n")
        outcomes = run_scenarios(policy, scenarios, client)
    judgements = judge_full(outcomes, policy.denied_status)
    simple = [judge_by_status(outcome, policy.denied_status) for outcome in outcomes]

    _print_table(judgements)
    print("\nÖzet (tam doğrulama): " + _summary(judgements))
    print("Karşılaştırma için basit kontrol (sadece durum kodu): " + _summary(simple))
    return _exit_code(judgements)


def _exit_code(judgements: list[Judgement]) -> int:
    """0: hepsi geçti. 1: en az bir HATALI. 2: en az bir test yapılamadı (BELİRSİZ); CI bunu da başarı saymamalı."""
    if any(j.verdict is Verdict.FAIL for j in judgements):
        return 1
    if any(j.verdict is Verdict.INCONCLUSIVE for j in judgements):
        return 2
    return 0


def _load(argv: list[str]) -> Policy:
    policy = load_policy(Path(argv[0]))
    if len(argv) == 2:
        # Adresi değiştirirken modeli yeniden doğruluyoruz: localhost kuralı atlanamasın.
        policy.target = Target.model_validate({**policy.target.model_dump(), "base_url": argv[1]})
    return policy


def _print_table(judgements: list[Judgement]) -> None:
    for j in judgements:
        scenario = j.outcome.scenario
        actor = scenario.actor or "-"
        status = j.outcome.status_code or "-"
        retried = f" [{j.outcome.attempts}. denemede]" if j.outcome.attempts > 1 and j.verdict is not Verdict.INCONCLUSIVE else ""
        print(f"{j.verdict.label:<9} {scenario.operation.key:36} {actor:<10} {status!s:>4}  {j.reason}{retried}")


def _summary(judgements: list[Judgement]) -> str:
    counts = {verdict: sum(j.verdict is verdict for j in judgements) for verdict in Verdict}
    return ", ".join(f"{verdict.label} {count}" for verdict, count in counts.items())


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
