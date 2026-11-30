"""Komut satırı arayüzü.

    python -m authz_tester check policies/vampi.yaml
    python -m authz_tester run policies/vampi.yaml --base-url http://localhost:5001 --report rapor.json

Çıkış kodları: 0 hepsi geçti, 1 en az bir HATALI, 2 yapılandırma ya da bağlantı hatası veya en az bir BELİRSİZ.
"""

from pathlib import Path
from typing import Annotated

import httpx
import typer
import yaml
from pydantic import ValidationError

from authz_tester import report
from authz_tester.executor import run_scenarios
from authz_tester.openapi import Operation, load_operations
from authz_tester.policy import Policy, Target, check_coverage, load_policy
from authz_tester.scenarios import generate_scenarios
from authz_tester.validator import judge_by_status, judge_full

app = typer.Typer(
    help="REST API'lerdeki yetkilendirme hatalarını (BOLA, BFLA) OpenAPI ve kural dosyasına göre test eder.",
    no_args_is_help=True,
    add_completion=False,
)

PolicyArgument = Annotated[Path, typer.Argument(help="Kural dosyası (YAML).", exists=True, dir_okay=False)]
StrictOption = Annotated[
    bool, typer.Option("--strict", help="Kuralı olmayan işlemleri uyarı değil hata say (CI'da önerilir).")
]


@app.command()
def check(policy_path: PolicyArgument, strict: StrictOption = False) -> None:
    """Kural dosyasını ve OpenAPI kapsamını doğrular. Hedefe istek atmaz."""
    policy, operations = _prepare(policy_path, None, strict)
    typer.echo(f"{len(operations)} işlem, {len(policy.rules)} kural: kural dosyası geçerli.")


@app.command()
def run(
    policy_path: PolicyArgument,
    base_url: Annotated[
        str | None, typer.Option(help="Kural dosyasındaki adresin yerine kullanılır; yalnızca localhost.")
    ] = None,
    report_path: Annotated[Path | None, typer.Option("--report", help="JSON raporun yazılacağı dosya.")] = None,
    strict: StrictOption = False,
) -> None:
    """Senaryoları hedefe karşı çalıştırır ve sonuçları raporlar."""
    policy, operations = _prepare(policy_path, base_url, strict)
    scenarios = generate_scenarios(policy, operations)

    with httpx.Client(base_url=policy.target.base_url) as client:
        try:
            # Her senaryonun ayrı ayrı bağlanmayı denemesindense hedefe bir kez bakıyoruz.
            client.get("/")
        except httpx.HTTPError as error:
            typer.echo(f"HATA: {policy.target.base_url} adresine bağlanılamadı ({type(error).__name__}). Hedef çalışıyor mu?")
            raise typer.Exit(2)
        typer.echo(f"Hedef: {policy.target.base_url}, {len(scenarios)} senaryo çalıştırılıyor...\n")
        outcomes = run_scenarios(policy, scenarios, client)

    judgements = judge_full(outcomes, policy.denied_status)
    simple = [judge_by_status(outcome, policy.denied_status) for outcome in outcomes]
    code = report.exit_code(judgements)

    report.print_table(judgements, typer.echo)
    typer.echo("\nÖzet (tam doğrulama): " + report.format_counts(report.count_verdicts(judgements)))
    typer.echo("Karşılaştırma için basit kontrol (sadece durum kodu): " + report.format_counts(report.count_verdicts(simple)))
    failing = report.failing_operations(judgements)
    typer.echo(f"HATALI işlemler ({len(failing)}): " + (", ".join(failing) if failing else "yok"))

    if report_path is not None:
        report.write_report(report_path, report.build_report(policy, policy_path, judgements, simple, code))
        typer.echo(f"Rapor yazıldı: {report_path}")
    raise typer.Exit(code)


def _prepare(policy_path: Path, base_url: str | None, strict: bool) -> tuple[Policy, list[Operation]]:
    """Kural dosyasını yükler, gerekirse adresi değiştirir ve kapsamı kontrol eder. Sorun varsa çıkış kodu 2."""
    try:
        policy = load_policy(policy_path)
        if base_url is not None:
            # Adresi değiştirirken modeli yeniden doğruluyoruz: localhost kuralı atlanamasın.
            policy.target = Target.model_validate({**policy.target.model_dump(), "base_url": base_url})
        operations = load_operations(policy.target.openapi)
    except (OSError, ValidationError, yaml.YAMLError) as error:
        typer.echo(f"HATA: kural dosyası yüklenemedi:\n{error}")
        raise typer.Exit(2)

    coverage = check_coverage(policy, operations)
    for key in coverage.missing:
        typer.echo(f"{'HATA' if strict else 'UYARI'}: {key} için kural yok, test edilmeyecek")
    for error in coverage.errors:
        typer.echo(f"HATA: {error}")
    if coverage.errors or (strict and coverage.missing):
        raise typer.Exit(2)
    return policy, operations
