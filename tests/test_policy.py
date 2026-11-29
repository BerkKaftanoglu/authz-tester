"""policy.py testleri. Sadece dosya okur; VAmPI'nin çalışması gerekmez."""

from pathlib import Path
from typing import Any

import pytest
import yaml
from pydantic import ValidationError

from authz_tester.openapi import load_operations
from authz_tester.policy import Policy, check_coverage, load_policy

ROOT = Path(__file__).parent.parent
POLICY_PATH = ROOT / "policies" / "vampi.yaml"
SPEC_PATH = ROOT / "specs" / "vampi-openapi.yml"


@pytest.fixture
def raw_policy() -> dict[str, Any]:
    """Kural dosyasının doğrulanmamış hali; testler bunu bozup hatanın yakalandığını kontrol eder."""
    return yaml.safe_load(POLICY_PATH.read_text(encoding="utf-8"))


def test_vampi_policy_is_valid_and_covers_every_operation() -> None:
    policy = load_policy(POLICY_PATH)
    report = check_coverage(policy, load_operations(policy.target.openapi))
    assert report.missing == []
    assert report.errors == []


def test_rejects_non_local_target(raw_policy: dict[str, Any]) -> None:
    raw_policy["target"]["base_url"] = "https://example.com"
    with pytest.raises(ValidationError, match="localhost"):
        Policy.model_validate(raw_policy)


def test_rejects_misspelled_field(raw_policy: dict[str, Any]) -> None:
    raw_policy["rules"]["GET /me"]["acess"] = "public"
    with pytest.raises(ValidationError, match="acess"):
        Policy.model_validate(raw_policy)


def test_rejects_malformed_operation_key(raw_policy: dict[str, Any]) -> None:
    raw_policy["rules"]["get /me"] = raw_policy["rules"].pop("GET /me")
    with pytest.raises(ValidationError, match="METOT /yol"):
        Policy.model_validate(raw_policy)


def test_owner_rule_needs_resource(raw_policy: dict[str, Any]) -> None:
    del raw_policy["rules"]["GET /books/v1/{book_title}"]["resource"]
    with pytest.raises(ValidationError, match="kaynak"):
        Policy.model_validate(raw_policy)


def test_skip_rule_needs_reason(raw_policy: dict[str, Any]) -> None:
    del raw_policy["rules"]["GET /createdb"]["reason"]
    with pytest.raises(ValidationError, match="gerekçe"):
        Policy.model_validate(raw_policy)


def test_coverage_reports_missing_and_unknown_operations(raw_policy: dict[str, Any]) -> None:
    del raw_policy["rules"]["GET /me"]
    raw_policy["rules"]["GET /yeni-endpoint"] = {"access": "public"}
    report = check_coverage(Policy.model_validate(raw_policy), load_operations(SPEC_PATH))
    assert report.missing == ["GET /me"]
    assert report.errors == ["GET /yeni-endpoint: OpenAPI dosyasında böyle bir işlem yok"]


def test_coverage_requires_resource_for_path_params(raw_policy: dict[str, Any]) -> None:
    del raw_policy["rules"]["GET /users/v1/{username}"]["resource"]
    report = check_coverage(Policy.model_validate(raw_policy), load_operations(SPEC_PATH))
    assert any("{username}" in error for error in report.errors)


def test_password_is_hidden_in_repr() -> None:
    alice = load_policy(POLICY_PATH).users["alice"]
    assert alice.password not in repr(alice)
