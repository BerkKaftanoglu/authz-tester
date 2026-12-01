# authz-tester

REST API'lerdeki **yetkilendirme hatalarını** otomatik olarak bulan bir komut satırı test aracı. Araç, API'nin OpenAPI tanım dosyasını ve "kim neye erişebilir" sorusunu cevaplayan bir kural dosyasını alır; bunlardan testleri kendisi üretir. Her işlemi farklı kullanıcılarla ve oturumsuz olarak çağırır, sonra her senaryo için **GEÇTİ / HATALI** kararı verir. HATALI sonuç varsa sıfır olmayan çıkış koduyla biter; böylece her kod değişikliğinden sonra CI içinde çalıştırılabilir.

BİL 420 Siber Güvenliğe Giriş (2026 Güz) dönem projesi. Berk Kaftanoğlu, Bilgisayar Mühendisliği.

## Neden?

[OWASP API Security Top 10 (2023)](https://owasp.org/API-Security/editions/2023/en/0x11-t10/) listesinde nesne düzeyinde yetkilendirme hatası (BOLA) birinci, fonksiyon düzeyinde yetkilendirme hatası (BFLA) beşinci sırada. İkisinde de kullanıcı **kimliğini doğrulamıştır** (geçerli bir token'ı vardır), ama sunucu **yetkisini** kontrol etmez. Örneğin Bob, URL'deki kitap adını değiştirerek Alice'in kitabının sırrını okuyabilir.

Bu hatalar genel amaçlı tarayıcılarla zor yakalanır. Bir yanıtın hatalı olup olmadığı, kimin neye erişebileceği bilinmeden anlaşılamaz. OpenAPI dosyası da bu bilgiyi vermez: `security` alanı sadece "bu işlem için giriş gerekir" der, "kimin kaydına" demez.

**Benzer araçlardan farkı:** Burp eklentileri [Autorize](https://github.com/PortSwigger/autorize) ve [AuthMatrix](https://github.com/SecurityInnovation/AuthMatrix) ile [ZAP Access Control Testing](https://www.zaproxy.org/docs/desktop/addons/access-control-testing/) grafik arayüzlü araçlar ve test edilecek isteklerin bir insanın uygulamada gezinmesiyle toplanmasına dayanıyor. authz-tester ise:

- Testleri **OpenAPI dosyasından ve yazılı kurallardan** üretir; kimsenin uygulamada gezinmesi gerekmez.
- **Komut satırında**, insan müdahalesi olmadan çalışır ve sonucu **çıkış koduyla** bildirir (CI için).
- OpenAPI'de olup **kuralı olmayan yeni bir endpoint** için uyarı verir (`--strict` ile hata).
- Sadece durum koduna değil, **işlemin yan etkisine** ve **yanıtın içeriğine** de bakar (aşağıda).

## Nasıl çalışır?

```
OpenAPI dosyası ─┐
                 ├─► senaryolar ─► istekler ─► kanıt ─► karar ─► konsol tablosu, JSON rapor, çıkış kodu
Kural dosyası  ──┘
```

1. **Senaryolar:** Kuralı olan her işlem dört aktörle çağrılır: kaynağın **sahibi**, aynı roldeki **başka bir kullanıcı**, **yönetici** ve **oturumsuz** istek. Kurala göre her aktörün isteğinin kabul mü, ret mi edilmesi gerektiği bellidir.
2. **Yürütme:** Her senaryodan önce veritabanı sıfırlanır, kullanıcılar kaydedilir ve kaynak (ör. kitap) sahibinin adına oluşturulur. Böylece senaryolar birbirini etkilemez.
3. **Karar (tam doğrulama):** Yasak bir senaryoda araç kanıtlara şu sırayla bakar:
   - **Yan etki (`verify`):** Değişiklik yapan işlemlerde istekten sonra sahibin kaydı gerçekten değişti mi? Değiştiyse HATALI, değişmediyse durum kodu ne olursa olsun GEÇTİ.
   - **Sızıntı (`sensitive`):** Yanıtta sahibin gizli verisi (ör. kitabın sırrı) var mı? Varsa HATALI.
   - **Durum kodu:** 401, 403 ya da 404 ise reddedilmiştir (GEÇTİ); 2xx ise kabul edilmiştir (HATALI); diğer kodlarda karar verilemez (BELİRSİZ).
4. **Temel senaryo kontrolü:** Sahibin kendi isteği çalışmadıysa, aynı kuraldaki retler bir şey kanıtlamaz (sistem herkesi reddediyor olabilir); bu retler BELİRSİZ sayılır.
5. **Hata ile ret ayrı tutulur:** Giriş yapılamadıysa, bağlantı koptuysa ya da sunucu 5xx döndüyse test yapılamamıştır; sonuç BELİRSİZ olur, "reddedildi" sayılmaz. Böyle senaryolar temiz bir veritabanıyla baştan çalıştırılır (en fazla 3 deneme). Gerçek kararlar (401/403/404/2xx) asla tekrar denenmez.

Araç her çalıştırmada, karşılaştırma için **basit kontrolün** (sadece durum koduna bakan) sonucunu da yazar.

## Kurulum

Gereksinimler: Python 3.12+, Docker.

```powershell
git clone <depo-adresi> authz-tester
cd authz-tester
python -m venv .venv
.venv\Scripts\activate            # Linux/macOS: source .venv/bin/activate
python -m pip install -e ".[dev]"
```

Test hedefi [VAmPI](https://github.com/erev0s/VAmPI) (bilerek zafiyetli bırakılmış bir eğitim API'si), iki sürüm halinde:

```powershell
docker run -d --name vampi      -p 5000:5000                  erev0s/vampi:latest   # zafiyetli
docker run -d --name vampi-safe -p 5001:5000 -e vulnerable=0  erev0s/vampi:latest   # güvenli
```

Sonraki seferlerde `docker start vampi vampi-safe` yeterli.

## Kullanım

```powershell
python -m authz_tester check policies/vampi.yaml                    # kural dosyasını doğrular, istek atmaz
python -m authz_tester run policies/vampi.yaml                      # zafiyetli sürüme karşı (5000)
python -m authz_tester run policies/vampi.yaml --base-url http://localhost:5001 --report rapor.json
python -m authz_tester --help
```

Paket kurulunca `authz-tester` komutu da tanımlanır (`authz-tester run ...`). Windows'ta **Akıllı Uygulama Denetimi** açıksa sanal ortamdaki imzasız `.exe` dosyaları engellenir; o durumda `python -m authz_tester` kullanın.

| Seçenek | Anlamı |
|---|---|
| `--base-url` | Kural dosyasındaki adresin yerine kullanılır. Yalnızca localhost kabul edilir. |
| `--report DOSYA` | Maskelenmiş JSON rapor yazar: özet, HATALI işlemler, her senaryonun kanıt alıntısı. |
| `--strict` | Kuralı olmayan işlem uyarı değil hata sayılır (CI'da önerilir). |

| Çıkış kodu | Anlamı |
|---|---|
| 0 | Bütün senaryolar geçti. |
| 1 | En az bir HATALI: bir yetkilendirme hatası var. |
| 2 | Yapılandırma ya da bağlantı hatası, en az bir BELİRSİZ sonuç ya da `--strict` ile kuralı olmayan işlem. |

Örnek çıktı (zafiyetli sürüm, kısaltılmış):

```
HATALI    GET /users/v1/_debug                 anonymous   200  yasak erişim kabul edildi (200)
GEÇTİ     PUT /users/v1/{username}/email       other       204  sunucu 204 döndü ama sahibin kaydı değişmedi
HATALI    PUT /users/v1/{username}/password    other       204  sahibin kaydı değişti (204)
HATALI    GET /books/v1/{book_title}           other       200  yanıtta sahibin gizli verisi var (200)
GEÇTİ     GET /books/v1/{book_title}           anonymous   401  reddedildi (401)

Özet (tam doğrulama): GEÇTİ 45, HATALI 7, BELİRSİZ 0, ATLANDI 1
Karşılaştırma için basit kontrol (sadece durum kodu): GEÇTİ 43, HATALI 9, BELİRSİZ 0, ATLANDI 1
HATALI işlemler (3): GET /users/v1/_debug, PUT /users/v1/{username}/password, GET /books/v1/{book_title}
```

## Kural dosyası

Kural dosyası API'nin **olması gereken** davranışını anlatır; şu anki davranışını değil. Hangi işlemlerin var olduğu OpenAPI'den gelir. Tam örnek: [policies/vampi.yaml](policies/vampi.yaml); her kuralın gerekçesi yanında yorum olarak yazılı.

| Erişim seviyesi | Kim erişebilir? |
|---|---|
| `public` | Herkes, oturumsuz istek dahil |
| `authenticated` | Giriş yapmış herkes |
| `owner` | Sadece kaynağın sahibi |
| `admin` | Sadece yönetici |
| `skip` | Test edilmez; gerekçe (`reason`) zorunlu |

Kısaltılmış örnek:

```yaml
target:
  base_url: http://localhost:5000         # yalnızca localhost; başka adres kabul edilmez
  openapi: ../specs/vampi-openapi.yml
  reset: GET /createdb                    # her senaryodan önce çağrılır

actors: {owner: alice, other: bob, admin: admin}

resources:
  book:
    path_param: book_title
    id: "{owner}-kitap"                   # {owner} sahibin kullanıcı adıyla değiştirilir
    create:
      operation: POST /books/v1
      body: {book_title: "{owner}-kitap", secret: "{owner}-gizli-sir"}
    sensitive: "{owner}-gizli-sir"        # yasak bir yanıtta görünürse sızıntı var

rules:
  "GET /books/v1/{book_title}":
    access: owner
    resource: book
  "PUT /users/v1/{username}/password":
    access: owner
    resource: user
    body: {password: degisti-parola-1}
    verify:                               # istekten sonra: sahip yeni parolayla girebiliyor mu?
      operation: POST /users/v1/login
      body: {username: "{owner}", password: degisti-parola-1}
      changed_if_contains: auth_token
```

Kural dosyası yüklenirken doğrulanır: bilinmeyen alanlar (yazım hataları), kaynaksız `owner` kuralları, gerekçesiz `skip` kuralları ve OpenAPI'de olmayan işlemler hata verir.

## Değerlendirme

Araç VAmPI'nin iki sürümüne karşı 3'er kez çalıştırıldı; üç çalıştırma da aynı sonucu verdi. Zafiyetler işlem düzeyinde sayıldı. Doğru cevaplar VAmPI'nin kendi zafiyet listesinden ve kaynak kodunun incelenmesinden geliyor ([evaluation/evaluate.py](evaluation/evaluate.py) içinde, kaynaklarıyla). Ayrıntılar: [evaluation/results.md](evaluation/results.md); kanıt raporları: [evaluation/reports/](evaluation/reports/).

| Hedef | Kontrol | Yakalanan zafiyet | Yanlış alarm (işlem) | İzinli erişim geçti |
|---|---|---|---|---|
| VAmPI zafiyetli | Basit (sadece durum kodu) | 3/3 | 1 | 35/35 |
| VAmPI zafiyetli | **Tam doğrulama** | **3/3** | **0** | 35/35 |
| VAmPI güvenli | Basit (sadece durum kodu) | 1/1 | 2 | 35/35 |
| VAmPI güvenli | **Tam doğrulama** | **1/1** | **0** | 35/35 |

**Ana bulgu:** VAmPI'nin parola ve e-posta değiştirme işlemleri, başka bir kullanıcının adına yapılan isteği reddetmek yerine **204 döndürüp işlemi sessizce isteği yapanın kendi hesabına uyguluyor** (güvenli sürümde parola, iki sürümde de e-posta). Sadece durum koduna bakan bir kontrol bunları zafiyet sanıyor. Tam doğrulama, sahibin kaydının gerçekten değişip değişmediğine bakarak bu yanlış alarmları gideriyor.

Tekrar üretmek için (VAmPI'nin iki sürümü çalışırken):

```powershell
python evaluation/evaluate.py --runs 3
```

## Sınırlılıklar

- **Tek uygulama, küçük örnek.** Değerlendirme tek bir eğitim API'si ve 3 (güvenli sürümde 1) zafiyet üzerinde yapıldı; sonuçlar genellenemez.
- **Güvenli sürümde `_debug` açık.** VAmPI'nin `debug()` fonksiyonunda zafiyet modu kontrolü yok; bu bulgu yanlış alarm değil, doğru cevaba dahil edildi.
- **Temel senaryo kontrolü** VAmPI çalıştırmalarında hiç tetiklenmedi (BELİRSİZ 0); doğru çalıştığını birim testleri gösteriyor.
- **Kural dosyasını aracı geliştiren taraf yazdı** ve VAmPI'nin kaynak kodu okunmuştu. Gerçek kullanımda kuralları API'yi tanıyan biri yazar; kurallardaki hataların sonuca etkisi ölçülmedi.
- **VAmPI'ye özgü kısımlar:** Kayıt isteğinin alan adları (`username`, `password`, `email`) ve kaydın başarısının `"status": "success"` ile anlaşılması; yol başına en fazla bir parametre; `$ref` gibi gelişmiş OpenAPI özellikleri desteklenmiyor.
- **VAmPI'nin rastgele hatası:** Veritabanını sıfırlarken ve kayıt sırasında rastgele kitap adları çakışıp 500 dönebiliyor. Araç bu senaryoları baştan çalıştırıyor ve raporda belirtiyor.

## Etik

- Araç **yalnızca yerel laboratuvar hedeflerine** (localhost) istek atar. Bu kural kodda zorunlu: başka bir adres verilirse kural dosyası yüklenmez.
- Testlerde sadece sentetik kullanıcılar ve veriler kullanılır.
- Token'lar, parolalar ve gizli değerler raporlarda **maskelenir** (`***`).

## Testler

```powershell
python -m pytest -v
```

VAmPI'ye istek atan testler, VAmPI çalışmıyorsa "atlandı" olarak işaretlenir; diğerleri (OpenAPI okuma, kural doğrulama, karar mantığı, maskeleme) her ortamda çalışır.

## Proje yapısı

```
authz_tester/
  cli.py         komut satırı (check, run)
  openapi.py     OpenAPI dosyasından işlemleri okur
  policy.py      kural dosyası modelleri, doğrulama, kapsam kontrolü
  scenarios.py   senaryo üretimi (dört aktör)
  session.py     kayıt, giriş, süreye göre yenilenen token
  executor.py    istekleri gönderir, kanıt toplar
  validator.py   basit kontrol ve tam doğrulama
  report.py      konsol tablosu, JSON rapor, maskeleme, çıkış kodu
policies/vampi.yaml        VAmPI kural dosyası
specs/vampi-openapi.yml    VAmPI'nin OpenAPI dosyası
evaluation/                değerlendirme betiği, sonuçlar, kanıt raporları
tests/                     pytest testleri
deneme.py                  ilk keşif betiği (BOLA'nın elle bulunması)
```
