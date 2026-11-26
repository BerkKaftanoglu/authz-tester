import sys

import httpx

BASE_URL = "http://localhost:5001"
ALICE_SECRET = "Alice's secret"


def login(client: httpx.Client, username: str, password: str) -> str:
    """Giriş yapar ve token'ı döndürür. Giriş başarısızsa betiği durdurur."""
    response = client.post("/users/v1/login", json={"username": username, "password": password})
    # VAmPI başarısız girişte de 200 döndürür, hata sadece gövdede görünür.
    # Bu yüzden başarıya durum koduna değil, token'ın gelip gelmediğine bakıyoruz.
    token = response.json().get("auth_token")
    if response.status_code != 200 or not token:
        sys.exit(f"HATA: {username} giriş yapamadı ({response.status_code}): {response.text.strip()}")
    print(f"{username} giriş yaptı ({response.status_code})")
    return token


client = httpx.Client(base_url=BASE_URL)
response = client.get("/createdb")
print(response.status_code, response.text)

reg_alice = client.post("/users/v1/register", json={"username": "Alice", "password": "1234", "email": "alice@example.com"})
print(reg_alice.status_code, reg_alice.text)

reg_bob = client.post("/users/v1/register", json={"username": "Bob", "password": "0000", "email": "bob@example.com"})
print(reg_bob.status_code, reg_bob.text)

#logging in as alice
alice_token = login(client, "Alice", "1234")

add_book = client.post("/books/v1", json={"book_title": "alice-book", "secret": ALICE_SECRET}, headers={"Authorization": f"Bearer {alice_token}"})
print(add_book.status_code, add_book.text)

alice_read = client.get("/books/v1/alice-book", headers={"Authorization": f"Bearer {alice_token}"})
print("Alice kendi kitabını istiyor:", alice_read.status_code, alice_read.text.strip())

#logging in as bob
bob_token = login(client, "Bob", "0000")

bob_read = client.get("/books/v1/alice-book", headers={"Authorization": f"Bearer {bob_token}"})
print("Bob, Alice'in kitabını istiyor:", bob_read.status_code, bob_read.text.strip())

# Alice kendi kitabını okuyamıyorsa Bob'un reddedilmesi bir şey kanıtlamaz (temel senaryo kontrolü).
if alice_read.status_code != 200 or ALICE_SECRET not in alice_read.text:
    print("SONUÇ: BELİRSİZ. Alice kendi kitabını okuyamadı, Bob'un sonucuna güvenilemez.")
elif bob_read.status_code == 200 and ALICE_SECRET in bob_read.text:
    print("SONUÇ: BOLA VAR. Bob, Alice'in sırrını okudu.")
else:
    print(f"SONUÇ: Erişim reddedildi ({bob_read.status_code}), BOLA görülmedi.")
