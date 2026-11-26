import time

import httpx


class RegistrationError(Exception):
    """Raised when a registration error occurs."""


class LoginError(Exception):
    """Raised when a login error occurs."""


def register(client: httpx.Client, username: str, password: str, email: str) -> None:
    """Registers a new user. Raises RegistrationError on failure."""
    response = client.post("/users/v1/register", json={"username": username, "password": password, "email": email})
    if response.json().get("status") != "success":
        raise RegistrationError(f"Registration failed for {username} ({response.status_code}): {response.text.strip()}")


def login(client: httpx.Client, username: str, password: str) -> str:
    """Logs in a user and returns the auth token. Raises LoginError on failure."""
    response = client.post("/users/v1/login", json={"username": username, "password": password})
    token = response.json().get("auth_token")
    if response.status_code != 200 or not token:
        raise LoginError(f"Login failed for {username} ({response.status_code}): {response.text.strip()}")
    return token


class UserSession:
    """Bir kullanıcının oturumunu tutar ve süresi dolmamış token verir"""

    def __init__(self, client: httpx.Client, username: str, password: str, token_max_age: int = 50):
        self.client = client
        self.username = username
        self.password = password
        self.token_max_age = token_max_age
        self.moment_of_token_retrieval = 0
        self.token: str | None = None

    def auth_headers(self) -> dict[str, str]:
        """Returns the authorization headers for the current session."""
        if self.token is None or (time.monotonic() - self.moment_of_token_retrieval) >= self.token_max_age:
            self.token = login(self.client, self.username, self.password)
            self.moment_of_token_retrieval = time.monotonic()
        return {"Authorization": f"Bearer {self.token}"}