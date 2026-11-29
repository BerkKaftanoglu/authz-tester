"""session.py testleri. VAmPI'nin çalışıyor olması gerekir; çalışmıyorsa testler atlanır."""

import time

import httpx
import pytest

from authz_tester import session
from authz_tester.session import LoginError, RegistrationError, UserSession, login, register


def test_register_new_user_succeeds(client: httpx.Client) -> None:
    # Hata fırlatılmazsa test geçer.
    register(client, "bob", "0000", "bob@example.com")


def test_register_existing_user_raises(client: httpx.Client, alice: tuple[str, str]) -> None:
    # VAmPI bu durumda da 200 döner; hata sadece yanıttaki "status" alanında görünür.
    with pytest.raises(RegistrationError):
        register(client, "alice", "1234", "alice@example.com")


def test_login_returns_token(client: httpx.Client, alice: tuple[str, str]) -> None:
    username, password = alice
    token = login(client, username, password)
    assert isinstance(token, str) and token


def test_login_wrong_password_raises(client: httpx.Client, alice: tuple[str, str]) -> None:
    # VAmPI başarısız girişte de 200 döner; login() bunu token'ın yokluğundan anlamalı.
    username, _ = alice
    with pytest.raises(LoginError) as error:
        login(client, username, "yanlis-sifre")
    # Etik kuralımız: parola hata mesajlarına sızmamalı.
    assert "yanlis-sifre" not in str(error.value)


@pytest.fixture
def login_calls(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """login() her çağrıldığında kullanıcı adını bu listeye ekler. Asıl login() yine çalışır."""
    calls: list[str] = []
    real_login = session.login

    def counting_login(client: httpx.Client, username: str, password: str, **kwargs: str) -> str:
        calls.append(username)
        return real_login(client, username, password, **kwargs)

    # UserSession, login'i session modülünden çağırır; bu yüzden orada değiştiriyoruz.
    monkeypatch.setattr(session, "login", counting_login)
    return calls


def test_session_reuses_token(client: httpx.Client, alice: tuple[str, str], login_calls: list[str]) -> None:
    username, password = alice
    user = UserSession(client, username, password)
    first = user.auth_headers()
    second = user.auth_headers()
    assert first == second
    # Token'ların aynı olması tek başına yetmez: aynı saniyedeki iki giriş de aynı token'ı üretir.
    assert login_calls == [username]


def test_session_renews_expired_token(client: httpx.Client, alice: tuple[str, str], login_calls: list[str]) -> None:
    username, password = alice
    user = UserSession(client, username, password, token_max_age=1)
    user.auth_headers()
    time.sleep(1.1)
    user.auth_headers()
    assert login_calls == [username, username]


def test_session_logs_in_lazily_and_raises_on_wrong_password(client: httpx.Client, alice: tuple[str, str]) -> None:
    username, _ = alice
    # Oturumu oluşturmak sunucuya istek atmaz; giriş ilk auth_headers() çağrısında yapılır.
    user = UserSession(client, username, "yanlis-sifre")
    with pytest.raises(LoginError):
        user.auth_headers()


def test_session_headers_are_accepted_by_api(client: httpx.Client, alice: tuple[str, str]) -> None:
    username, password = alice
    user = UserSession(client, username, password)
    response = client.post("/books/v1", json={"book_title": "alice-book", "secret": "s"}, headers=user.auth_headers())
    assert response.status_code == 200
    assert response.json().get("status") == "success"


def test_session_repr_hides_password_and_token(client: httpx.Client) -> None:
    # Ayırt edici bir parola seçiyoruz: "1234" gibi kısa bir parola,
    # repr'deki bellek adresinde (ör. 0x...1234...) tesadüfen geçebilir ve testi yanıltır.
    password = "carol-gizli-parola"
    register(client, "carol", password, "carol@example.com")
    user = UserSession(client, "carol", password)
    user.auth_headers()
    assert user.token is not None
    assert password not in repr(user)
    assert user.token not in repr(user)
