"""report.py testleri: maskeleme. VAmPI gerekmez."""

import json

from authz_tester.report import BODY_EXCERPT_LENGTH, MASK, mask_body


def test_masks_secret_fields_tokens_and_known_values() -> None:
    body = json.dumps({
        "users": [{"username": "name2", "password": "pass2"}],
        "auth_token": "eyJhbGciOi.eyJzdWIiOi.c2lnbmF0dXJl",
        "note": "alice-gizli-sir burada",
    })
    masked = mask_body(body, ["alice-gizli-sir"])
    for secret in ("pass2", "eyJhbGciOi", "alice-gizli-sir"):
        assert secret not in masked
    assert "name2" in masked  # gizli olmayan bilgi kanıt olarak kalır
    assert MASK in masked


def test_masks_tokens_in_non_json_bodies() -> None:
    masked = mask_body("<html>token: eyJhbGciOi.eyJzdWIiOi.c2lnbmF0dXJl</html>", [])
    assert "eyJ" not in masked


def test_empty_secret_does_not_break_the_text() -> None:
    assert mask_body('{"a": "b"}', [""]) == '{"a": "b"}'


def test_body_excerpt_is_truncated() -> None:
    assert len(mask_body("x" * 1000, [])) == BODY_EXCERPT_LENGTH
