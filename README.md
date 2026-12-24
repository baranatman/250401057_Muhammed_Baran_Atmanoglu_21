# Bağlantı ve Form Toplayıcı

**Siber Saldırı ve Savunma Yöntemleri — Dönem Sonu Bireysel Proje (Konu 21)**
OSTİM Teknik Üniversitesi · Bilişim Güvenliği Teknolojisi
Öğrenci: Muhammed Baran Atmanoğlu — No: 250401057

## Amaç
Verilen bir HTML sayfasındaki tüm `<a href>` bağlantılarını ve `<form>` alanlarını
**regex (`re`)** ile ayrıştırır, her bulguya bir **güvenlik risk seviyesi (severity)**
ve **öneri** atayarak sonucu **yapılandırılmış bir JSON raporu** olarak kaydeder.

## Kullanım
```bash
python3 baglanti_form_toplayici.py ornek_sayfa.html
```
Program ekrana özet basar ve `rapor_<tarih>.json` adıyla ayrıntılı raporu oluşturur.

## Özellikler
- `<a href>` bağlantılarını ve `<form>` alanlarını regex ile çıkarır
- Formlarda **parola alanı** ve **CSRF gizli alanı** olup olmadığını tespit eder
- Her bulgu için **severity** (Low / Medium / High / Critical) + **öneri** üretir
- Risk kuralları:
  - `http://` action + parola alanı → **Critical** (parola şifresiz gider)
  - `method=get` + parola → **High** (parola URL'de/loglarda görünür)
  - `javascript:` bağlantı → **High** (olası XSS vektörü)
  - CSRF gizli alanı olmayan form → **Medium**
- Eşik değeri öğrenci numarasının son iki hanesinden türetilir (`57`)

## Dosyalar
| Dosya | Açıklama |
|-------|----------|
| `baglanti_form_toplayici.py` | Ana program |
| `ornek_sayfa.html` | Test girdisi (izole lab için örnek sayfa) |
| `ornek_cikti.json` | Örnek JSON çıktı |

## Kütüphaneler
Yalnızca Python 3 standart kütüphaneleri: `re`, `json`, `sys`, `os`, `datetime`

## Not
Tüm testler izole laboratuvar ortamında (Kali Linux) ve yerel dosyalar üzerinde yapılmıştır.
Gerçek/dış sistemlere yönelik herhangi bir test yapılmamıştır.
