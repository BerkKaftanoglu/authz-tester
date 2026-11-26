"""session.py testleri. VAmPI'nin çalışıyor olması gerekir; çalışmıyorsa testler atlanır."""

import httpx
import pytest

from authz_tester.session import LoginError, RegistrationError, login, register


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
