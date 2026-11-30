"""Sonuçları konsola ve JSON rapora yazar.

Etik kural: token'lar, parolalar ve gizli değerler raporda maskelenir. Rapor CI'da saklanabilir ve
başkalarıyla paylaşılabilir; içinde gerçek bir sır olmamalı.
"""

import json
import re
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from authz_tester import __version__
from authz_tester.policy import Policy
from authz_tester.validator import Judgement, Verdict

MASK = "***"
JWT = re.compile(r"eyJ[\w-]+\.[\w-]+\.[\w-]+")
SECRET_KEY = re.compile(r"pass|secret|token", re.IGNORECASE)
BODY_EXCERPT_LENGTH = 300


def exit_code(judgements: list[Judgement]) -> int:
    """0: hepsi geçti. 1: en az bir HATALI. 2: en az bir test yapılamadı (BELİRSİZ); CI bunu da başarı saymamalı."""
    if any(j.verdict is Verdict.FAIL for j in judgements):
        return 1
    if any(j.verdict is Verdict.INCONCLUSIVE for j in judgements):
        return 2
    return 0


def count_verdicts(judgements: list[Judgement]) -> dict[str, int]:
    return {verdict.value: sum(j.verdict is verdict for j in judgements) for verdict in Verdict}


def format_counts(counts: dict[str, int]) -> str:
    return ", ".join(f"{Verdict(name).label} {count}" for name, count in counts.items())


def failing_operations(judgements: list[Judgement]) -> list[str]:
    """En az bir senaryosu HATALI olan işlemler; zafiyetler işlem düzeyinde böyle sayılır."""
    keys = [j.outcome.scenario.operation.key for j in judgements if j.verdict is Verdict.FAIL]
    return list(dict.fromkeys(keys))  # sırayı koruyarak tekrarları atar


def print_table(judgements: list[Judgement], echo: Callable[[str], Any] = print) -> None:
    for j in judgements:
        scenario = j.outcome.scenario
        actor = scenario.actor or "-"
        status = j.outcome.status_code or "-"
        retried = f" [{j.outcome.attempts}. denemede]" if j.outcome.attempts > 1 and j.verdict is not Verdict.INCONCLUSIVE else ""
        echo(f"{j.verdict.label:<9} {scenario.operation.key:36} {actor:<10} {status!s:>4}  {j.reason}{retried}")


def build_report(
    policy: Policy, policy_path: Path, judgements: list[Judgement], simple: list[Judgement], code: int
) -> dict[str, Any]:
    secrets = [user.password for user in policy.users.values()]
    secrets += [j.outcome.sensitive for j in judgements if j.outcome.sensitive]
    return {
        "tool": {"name": "authz-tester", "version": __version__},
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "target": policy.target.base_url,
        "policy": str(policy_path),
        "exit_code": code,
        "summary": {"full": count_verdicts(judgements), "simple": count_verdicts(simple)},
        "failing_operations": {"full": failing_operations(judgements), "simple": failing_operations(simple)},
        "scenarios": [_scenario_entry(full, quick, secrets) for full, quick in zip(judgements, simple)],
    }


def write_report(path: Path, report: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")


def mask_body(text: str, secrets: list[str]) -> str:
    """Yanıt gövdesinden kısa, maskelenmiş bir alıntı üretir.

    JSON ise adı parola, gizli değer ya da token'ı çağrıştıran alanların değerleri gizlenir. Ardından
    JWT'ye benzeyen metinler ve bilinen gizli değerler (kural dosyasındaki parolalar, kaynakların sırları)
    her yerde gizlenir.
    """
    try:
        text = json.dumps(_mask_json(json.loads(text)), ensure_ascii=False)
    except ValueError:
        pass  # JSON değil (ör. HTML hata sayfası); metin olarak maskelenir
    text = JWT.sub(MASK, text)
    for secret in secrets:
        if secret:  # boş bir metni değiştirmek her karakterin arasına MASK eklerdi
            text = text.replace(secret, MASK)
    return text[:BODY_EXCERPT_LENGTH]


def _mask_json(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: MASK if SECRET_KEY.search(key) else _mask_json(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_mask_json(item) for item in value]
    return value


def _scenario_entry(full: Judgement, simple: Judgement, secrets: list[str]) -> dict[str, Any]:
    outcome = full.outcome
    scenario = outcome.scenario
    expected = {True: "allowed", False: "denied", None: "skipped"}[scenario.expect_allowed]
    return {
        "operation": scenario.operation.key,
        "actor": scenario.actor,
        "user": scenario.user,
        "expected": expected,
        "verdict": full.verdict,
        "reason": full.reason,
        "simple_verdict": simple.verdict,
        "status_code": outcome.status_code,
        "verify_changed": outcome.verify_changed,
        "attempts": outcome.attempts,
        "body_excerpt": mask_body(outcome.body, secrets) if outcome.body else None,
    }
