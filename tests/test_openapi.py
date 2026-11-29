"""openapi.py testleri. Sadece dosya okur; VAmPI'nin çalışması gerekmez."""

from pathlib import Path

from authz_tester.openapi import load_operations

SPEC = Path(__file__).parent.parent / "specs" / "vampi-openapi.yml"


def test_loads_all_vampi_operations() -> None:
    keys = [op.key for op in load_operations(SPEC)]
    assert len(keys) == 14
    assert "GET /books/v1/{book_title}" in keys
    assert "DELETE /users/v1/{username}" in keys


def test_reads_security_and_path_params() -> None:
    operations = {op.key: op for op in load_operations(SPEC)}
    book = operations["GET /books/v1/{book_title}"]
    assert book.requires_auth
    assert book.path_params == ["book_title"]
    # Spec, _debug için kimlik doğrulama istemiyor: zafiyet spec'in kendisinde de görünüyor.
    assert not operations["GET /users/v1/_debug"].requires_auth
    assert operations["GET /books/v1"].path_params == []
