import time

import httpx

REGISTER_ATTEMPTS = 3


class RegistrationError(Exception):
    """Raised when a registration error occurs."""


class LoginError(Exception):
    """Raised when a login error occurs."""


def _json_body(response: httpx.Response) -> dict:
    """Yanıt gövdesini sözlük olarak döndürür. JSON değilse (ör. sunucunun HTML hata sayfası) boş sözlük döner."""
    try:
        body = response.json()
    except ValueError:
        return {}
    return body if isinstance(body, dict) else {}


def register(
    client: httpx.Client, username: str, password: str, email: str, operation: str = "POST /users/v1/register"
) -> None:
    """Registers a new user. Raises RegistrationError on failure."""
    method, path = operation.split(" ", 1)
    # VAmPI her yeni kullanıcıya rastgele adlı bir kitap veriyor; ad çakışınca 500 dönüyor ve kayıt geri alınıyor.
    # Sunucu hatası bir karar değildir, birkaç kez denemek güvenli.
    for _ in range(REGISTER_ATTEMPTS):
        response = client.request(method, path, json={"username": username, "password": password, "email": email})
        if response.status_code < 500:
            break
    if _json_body(response).get("status") != "success":
        raise RegistrationError(f"Registration failed for {username} ({response.status_code}): {response.text.strip()}")


def login(
    client: httpx.Client,
    username: str,
    password: str,
    operation: str = "POST /users/v1/login",
    token_field: str = "auth_token",
) -> str:
    """Logs in a user and returns the auth token. Raises LoginError on failure."""
    method, path = operation.split(" ", 1)
    response = client.request(method, path, json={"username": username, "password": password})
    token = _json_body(response).get(token_field)
    if response.status_code != 200 or not token:
        raise LoginError(f"Login failed for {username} ({response.status_code}): {response.text.strip()}")
    return token


class UserSession:
    """Bir kullanıcının oturumunu tutar ve süresi dolmamış token verir"""

    def __init__(
        self,
        client: httpx.Client,
        username: str,
        password: str,
        token_max_age: float = 50,
        login_operation: str = "POST /users/v1/login",
        token_field: str = "auth_token",
    ):
        self.client = client
        self.username = username
        self.password = password
        self.token_max_age = token_max_age
        self.login_operation = login_operation
        self.token_field = token_field
        self.moment_of_token_retrieval = 0
        self.token: str | None = None

    def auth_headers(self) -> dict[str, str]:
        """Returns the authorization headers for the current session."""
        if self.token is None or (time.monotonic() - self.moment_of_token_retrieval) >= self.token_max_age:
            self.token = login(
                self.client,
                self.username,
                self.password,
                operation=self.login_operation,
                token_field=self.token_field,
            )
            self.moment_of_token_retrieval = time.monotonic()
        return {"Authorization": f"Bearer {self.token}"}