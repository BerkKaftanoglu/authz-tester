"""Testlerin ortak hazırlıkları (fixture'lar). pytest bu dosyayı kendiliğinden bulur."""

from collections.abc import Iterator

import httpx
import pytest

from authz_tester.session import register

VAMPI_URL = "http://localhost:5000"


@pytest.fixture
def client() -> Iterator[httpx.Client]:
    """VAmPI'ye bağlı bir istemci verir. Her testten önce veritabanını sıfırlar."""
    with httpx.Client(base_url=VAMPI_URL) as http_client:
        try:
            http_client.get("/createdb").raise_for_status()
        except httpx.ConnectError:
            pytest.skip(f"VAmPI'ye bağlanılamadı ({VAMPI_URL}). Docker Desktop'ı açıp 'docker start vampi' çalıştır.")
        yield http_client


@pytest.fixture
def alice(client: httpx.Client) -> tuple[str, str]:
    """Kayıtlı bir test kullanıcısı oluşturur ve (kullanıcı adı, parola) döndürür."""
    register(client, "alice", "1234", "alice@example.com")
    return "alice", "1234"
