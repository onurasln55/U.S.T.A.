# U.S.T.A.

PRODAFT USTA API'si için kod desteği.

## Dosyalar

| Dosya | Ne yapar |
|---|---|
| `usta_ioc_collector.py` | USTA'dan son 5 dakikanın zararlı IOC'lerini (IP, domain, hash) çeker. Hash'leri VirusTotal ile doğrular, doğrulananları McAfee TIE'a "Known Malicious" olarak yazar. IP ve domain için IBM SOAR (Resilient) üzerinde incident ve artifact açar. |
| `zerohour.py` | Bir URL'yi USTA Brand Protection (Zero Hour) üzerinden zararlı olarak bildirir. |

## usta_ioc_collector.py

Gereksinimler: `resilient`, `requests`, `dxlclient`, `dxltieclient`

Betikle aynı dizinde şu dosyalar aranır:

- `dxlclient.config`: OpenDXL provizyon dosyası (TIE bağlantısı için)
- `usta.log`: çalışma günlüğü (otomatik oluşur)

Çalıştırmadan önce doldurulacak yerler:

- Betik içindeki `Authorization: Bearer ` satırlarına USTA API token'ı
- `VIRUSTOTAL_API_KEYS` listesine bir veya daha fazla VirusTotal anahtarı (birden fazla anahtar sıralı kullanılır, anahtar başına 4 istek/dk)

Hash'ler en az `VT_MALICIOUS_THRESHOLD` (varsayılan 3) motor "malicious" derse TIE'a yazılır.

## Not

Token, anahtar, `dxlclient.config` ve log dosyaları repoya eklenmemelidir (`.gitignore`).
