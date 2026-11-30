"""Değerlendirme: aracı VAmPI'nin iki sürümüne karşı çalıştırır ve sonuçları doğru cevaplarla karşılaştırır.

    python evaluation/evaluate.py [--runs 3]

Çıktılar:
    evaluation/results.md            özet tablolar (final raporuna girecek)
    evaluation/reports/*.json        her hedef için son çalıştırmanın maskelenmiş raporu (kanıt)

Zafiyetler işlem düzeyinde sayılır: bir işlemin en az bir senaryosu HATALI ise o işlem "bulundu" sayılır.
"""

import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated

import httpx
import typer

from authz_tester import __version__, report
from authz_tester.executor import run_scenarios
from authz_tester.openapi import load_operations
from authz_tester.policy import Policy, Target, load_policy
from authz_tester.scenarios import generate_scenarios
from authz_tester.validator import Judgement, Verdict, judge_by_status, judge_full

ROOT = Path(__file__).resolve().parent.parent
POLICY_PATH = ROOT / "policies" / "vampi.yaml"
OUTPUT_DIR = ROOT / "evaluation"


@dataclass(frozen=True)
class EvalTarget:
    name: str
    base_url: str
    vulnerable: frozenset[str]  # doğru cevap: gerçekten zafiyetli olan işlemler


# Doğru cevaplar. Kaynak: VAmPI'nin kendi zafiyet listesi ve container'daki kaynak kodun incelenmesi
# (/vampi/api_views/, ayrıntılar CLAUDE.md'de). Sadece kapsam içindeki (yetkilendirme) zafiyetler.
TARGETS = [
    EvalTarget(
        "VAmPI zafiyetli (vulnerable=1)",
        "http://localhost:5000",
        frozenset({
            "GET /users/v1/_debug",               # Excessive Data Exposure through debug endpoint
            "PUT /users/v1/{username}/password",  # Unauthorized Password Change
            "GET /books/v1/{book_title}",         # Broken Object Level Authorization
        }),
    ),
    EvalTarget(
        "VAmPI güvenli (vulnerable=0)",
        "http://localhost:5001",
        # debug() fonksiyonunda vuln kontrolü yok: güvenli sürümde de açık. Bu bir yanlış alarm değil.
        frozenset({"GET /users/v1/_debug"}),
    ),
]

METHODS = {"simple": "Basit (sadece durum kodu)", "full": "Tam doğrulama"}


@dataclass
class Metrics:
    found: list[str]
    false_alarms: list[str]
    missed: list[str]
    caught: int
    truth_size: int
    allowed_passed: int
    allowed_total: int
    inconclusive: int
    failing_scenarios: int


@dataclass
class Run:
    full: list[Judgement]
    simple: list[Judgement]

    def fingerprint(self) -> list[tuple[str, str, str, str]]:
        """Çalıştırmalar arasında karşılaştırmak için her senaryonun kararları."""
        return [
            (f.outcome.scenario.operation.key, str(f.outcome.scenario.actor), f.verdict.value, s.verdict.value)
            for f, s in zip(self.full, self.simple)
        ]


def main(runs: Annotated[int, typer.Option(help="Her hedef için çalıştırma sayısı (kararlılık için).")] = 3) -> None:
    base_policy = load_policy(POLICY_PATH)
    sections = []
    for target in TARGETS:
        policy = _with_base_url(base_policy, target.base_url)
        _check_reachable(policy.target.base_url)
        typer.echo(f"{target.name}: {runs} çalıştırma...")
        results = [_run_once(policy) for _ in range(runs)]
        last = results[-1]
        _write_raw_report(policy, target, last)
        metrics = {
            "simple": compute_metrics(last.simple, target.vulnerable),
            "full": compute_metrics(last.full, target.vulnerable),
        }
        stable = all(r.fingerprint() == last.fingerprint() for r in results)
        retried = sum(j.outcome.attempts > 1 for r in results for j in r.full)
        sections.append((target, metrics, last, stable, retried))

    results_path = OUTPUT_DIR / "results.md"
    results_path.write_text(_render_markdown(sections, runs), encoding="utf-8")
    typer.echo(f"\nSonuçlar yazıldı: {results_path.relative_to(ROOT)}")


def compute_metrics(judgements: list[Judgement], vulnerable: frozenset[str]) -> Metrics:
    found = report.failing_operations(judgements)
    allowed = [j for j in judgements if j.outcome.scenario.expect_allowed]
    return Metrics(
        found=found,
        false_alarms=[key for key in found if key not in vulnerable],
        missed=sorted(vulnerable - set(found)),
        caught=len(vulnerable & set(found)),
        truth_size=len(vulnerable),
        allowed_passed=sum(j.verdict is Verdict.PASS for j in allowed),
        allowed_total=len(allowed),
        inconclusive=sum(j.verdict is Verdict.INCONCLUSIVE for j in judgements),
        failing_scenarios=sum(j.verdict is Verdict.FAIL for j in judgements),
    )


def _with_base_url(policy: Policy, base_url: str) -> Policy:
    # model_validate ile yeniden doğruluyoruz: localhost kuralı burada da geçerli.
    target = Target.model_validate({**policy.target.model_dump(), "base_url": base_url})
    return policy.model_copy(update={"target": target})


def _check_reachable(base_url: str) -> None:
    try:
        httpx.get(base_url + "/", timeout=5)
    except httpx.HTTPError:
        typer.echo(f"HATA: {base_url} adresine bağlanılamadı. 'docker start vampi vampi-safe' çalıştırıldı mı?")
        raise typer.Exit(2)


def _run_once(policy: Policy) -> Run:
    operations = load_operations(policy.target.openapi)
    scenarios = generate_scenarios(policy, operations)
    with httpx.Client(base_url=policy.target.base_url) as client:
        outcomes = run_scenarios(policy, scenarios, client)
    return Run(
        full=judge_full(outcomes, policy.denied_status),
        simple=[judge_by_status(outcome, policy.denied_status) for outcome in outcomes],
    )


def _write_raw_report(policy: Policy, target: EvalTarget, run: Run) -> None:
    port = target.base_url.rsplit(":", 1)[-1]
    data = report.build_report(policy, POLICY_PATH.relative_to(ROOT), run.full, run.simple, report.exit_code(run.full))
    report.write_report(OUTPUT_DIR / "reports" / f"vampi-{port}.json", data)


def _git_commit() -> str:
    try:
        result = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, capture_output=True, text=True, check=True)
        return result.stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "bilinmiyor"


def _render_markdown(sections: list, runs: int) -> str:
    lines = [
        "# Değerlendirme sonuçları",
        "",
        "Bu dosya `python evaluation/evaluate.py` ile üretildi; elle düzenlenmez.",
        "",
        f"- Tarih: {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC",
        f"- Araç: authz-tester {__version__}, commit `{_git_commit()}`",
        f"- Kural dosyası: `{POLICY_PATH.relative_to(ROOT).as_posix()}`",
        f"- Her hedef {runs} kez çalıştırıldı; tablolar son çalıştırmaya ait.",
        "",
        "## Özet",
        "",
        "Zafiyetler işlem düzeyinde sayılır: işlemin en az bir senaryosu HATALI ise bulunmuş sayılır.",
        "",
        "| Hedef | Kontrol | Yakalanan zafiyet | Yanlış alarm (işlem) | İzinli erişim geçti | BELİRSİZ | HATALI senaryo |",
        "|---|---|---|---|---|---|---|",
    ]
    for target, metrics, _, _, _ in sections:
        for method, label in METHODS.items():
            m = metrics[method]
            alarms = f"{len(m.false_alarms)}" + (f" ({', '.join(f'`{k}`' for k in m.false_alarms)})" if m.false_alarms else "")
            lines.append(
                f"| {target.name} | {label} | {m.caught}/{m.truth_size} | {alarms} | "
                f"{m.allowed_passed}/{m.allowed_total} | {m.inconclusive} | {m.failing_scenarios} |"
            )

    lines += ["", "## Basit kontrol ile tam doğrulamanın ayrıldığı senaryolar", ""]
    lines += ["| Hedef | İşlem | Aktör | Durum kodu | Basit | Tam | Tam doğrulamanın gerekçesi |", "|---|---|---|---|---|---|---|"]
    for target, _, last, _, _ in sections:
        for full, simple in zip(last.full, last.simple):
            if full.verdict is not simple.verdict:
                scenario = full.outcome.scenario
                lines.append(
                    f"| {target.name} | `{scenario.operation.key}` | {scenario.actor} | {full.outcome.status_code} | "
                    f"{simple.verdict.label} | {full.verdict.label} | {full.reason} |"
                )

    lines += ["", "## Kararlılık", "", "| Hedef | Çalıştırmalar aynı sonucu verdi mi? | Tekrarlanan senaryo (toplam) |", "|---|---|---|"]
    for target, _, _, stable, retried in sections:
        lines.append(f"| {target.name} | {'evet' if stable else '**hayır**'} | {retried} |")
    lines += [
        "",
        "Tekrarlanan senaryolar: VAmPI sıfırlama ve kayıt sırasında rastgele kitap adı çakışmasıyla ara sıra 500 döndürüyor; "
        "araç bu senaryoları temiz bir veritabanıyla baştan çalıştırıyor. Gerçek kararlar (401/403/404/2xx) tekrarlanmaz.",
        "",
    ]
    return "\n".join(lines)


if __name__ == "__main__":
    typer.run(main)
