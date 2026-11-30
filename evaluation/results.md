# Değerlendirme sonuçları

Bu dosya `python evaluation/evaluate.py` ile üretildi; elle düzenlenmez.

- Tarih: 2026-11-30 22:23 UTC
- Araç: authz-tester 0.1.0, commit `28f5d61`
- Kural dosyası: `policies/vampi.yaml`
- Her hedef 3 kez çalıştırıldı; tablolar son çalıştırmaya ait.

## Özet

Zafiyetler işlem düzeyinde sayılır: işlemin en az bir senaryosu HATALI ise bulunmuş sayılır.

| Hedef | Kontrol | Yakalanan zafiyet | Yanlış alarm (işlem) | İzinli erişim geçti | BELİRSİZ | HATALI senaryo |
|---|---|---|---|---|---|---|
| VAmPI zafiyetli (vulnerable=1) | Basit (sadece durum kodu) | 3/3 | 1 (`PUT /users/v1/{username}/email`) | 35/35 | 0 | 9 |
| VAmPI zafiyetli (vulnerable=1) | Tam doğrulama | 3/3 | 0 | 35/35 | 0 | 7 |
| VAmPI güvenli (vulnerable=0) | Basit (sadece durum kodu) | 1/1 | 2 (`PUT /users/v1/{username}/email`, `PUT /users/v1/{username}/password`) | 35/35 | 0 | 7 |
| VAmPI güvenli (vulnerable=0) | Tam doğrulama | 1/1 | 0 | 35/35 | 0 | 3 |

## Basit kontrol ile tam doğrulamanın ayrıldığı senaryolar

| Hedef | İşlem | Aktör | Durum kodu | Basit | Tam | Tam doğrulamanın gerekçesi |
|---|---|---|---|---|---|---|
| VAmPI zafiyetli (vulnerable=1) | `PUT /users/v1/{username}/email` | other | 204 | HATALI | GEÇTİ | sunucu 204 döndü ama sahibin kaydı değişmedi |
| VAmPI zafiyetli (vulnerable=1) | `PUT /users/v1/{username}/email` | admin | 204 | HATALI | GEÇTİ | sunucu 204 döndü ama sahibin kaydı değişmedi |
| VAmPI güvenli (vulnerable=0) | `PUT /users/v1/{username}/email` | other | 204 | HATALI | GEÇTİ | sunucu 204 döndü ama sahibin kaydı değişmedi |
| VAmPI güvenli (vulnerable=0) | `PUT /users/v1/{username}/email` | admin | 204 | HATALI | GEÇTİ | sunucu 204 döndü ama sahibin kaydı değişmedi |
| VAmPI güvenli (vulnerable=0) | `PUT /users/v1/{username}/password` | other | 204 | HATALI | GEÇTİ | sunucu 204 döndü ama sahibin kaydı değişmedi |
| VAmPI güvenli (vulnerable=0) | `PUT /users/v1/{username}/password` | admin | 204 | HATALI | GEÇTİ | sunucu 204 döndü ama sahibin kaydı değişmedi |

## Kararlılık

| Hedef | Çalıştırmalar aynı sonucu verdi mi? | Tekrarlanan senaryo (toplam) |
|---|---|---|
| VAmPI zafiyetli (vulnerable=1) | evet | 10 |
| VAmPI güvenli (vulnerable=0) | evet | 4 |

Tekrarlanan senaryolar: VAmPI sıfırlama ve kayıt sırasında rastgele kitap adı çakışmasıyla ara sıra 500 döndürüyor; araç bu senaryoları temiz bir veritabanıyla baştan çalıştırıyor. Gerçek kararlar (401/403/404/2xx) tekrarlanmaz.
