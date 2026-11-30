"""cli.py testleri. Son test zafiyetli VAmPI'ye (5000) istek atar; çalışmıyorsa atlanır."""

import json
import re
from pathlib import Path

import httpx
import yaml
from typer.testing import CliRunner

from authz_tester.cli import app

runner = CliRunner()
ROOT = Path(__file__).parent.parent
POLICY = str(ROOT / "policies" / "vampi.yaml")


def test_check_validates_policy_without_sending_requests() -> None:
    result = runner.invoke(app, ["check", POLICY])
    assert result.exit_code == 0
    assert "14 işlem, 14 kural" in result.output


def test_missing_policy_file_is_a_configuration_error() -> None:
    assert runner.invoke(app, ["check", "olmayan-dosya.yaml"]).exit_code == 2


def test_strict_turns_missing_rules_into_errors(tmp_path: Path) -> None:
    # Yeni bir endpoint eklenmiş ama kuralı yazılmamış gibi: kopyadan GET /me kuralını siliyoruz.
    data = yaml.safe_load(Path(POLICY).read_text(encoding="utf-8"))
    del data["rules"]["GET /me"]
    data["target"]["openapi"] = str(ROOT / "specs" / "vampi-openapi.yml")
    policy_copy = tmp_path / "eksik.yaml"
    policy_copy.write_text(yaml.safe_dump(data, allow_unicode=True), encoding="utf-8")

    relaxed = runner.invoke(app, ["check", str(policy_copy)])
    assert relaxed.exit_code == 0
    assert "UYARI: GET /me için kural yok" in relaxed.output

    strict = runner.invoke(app, ["check", str(policy_copy), "--strict"])
    assert strict.exit_code == 2
    assert "HATA: GET /me için kural yok" in strict.output


def test_run_refuses_non_local_target() -> None:
    result = runner.invoke(app, ["run", POLICY, "--base-url", "https://example.com"])
    assert result.exit_code == 2
    assert "localhost" in result.output


def test_run_on_vulnerable_vampi_finds_three_vulnerabilities(client: httpx.Client, tmp_path: Path) -> None:
    # client fixture'ı burada sadece VAmPI kapalıysa testi atlamak için isteniyor.
    report_path = tmp_path / "rapor.json"
    result = runner.invoke(app, ["run", POLICY, "--report", str(report_path)])
    assert result.exit_code == 1

    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["failing_operations"]["full"] == [
        "GET /users/v1/_debug",
        "PUT /users/v1/{username}/password",
        "GET /books/v1/{book_title}",
    ]
    # Basit kontrol e-postada yanlış alarm veriyor; tam doğrulama vermiyor.
    assert "PUT /users/v1/{username}/email" in report["failing_operations"]["simple"]

    # Etik kural: raporda token, parola ya da gizli değer olmamalı.
    text = report_path.read_text(encoding="utf-8")
    assert not re.search(r"eyJ[\w-]+\.[\w-]+\.[\w-]+", text)
    for secret in ("alice-parola-1", "bob-parola-1", "alice-gizli-sir", '"pass1"', '"pass2"'):
        assert secret not in text
