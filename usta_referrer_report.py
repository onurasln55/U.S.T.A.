#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
USTA'ya phishing referrer bildirimi (USTA'da "Zero Hour" olarak geçer).

Bir phishing sitesinin bizden veri çektiğini (referrer) tespit ettiğimizde, o
URL'yi USTA Brand Protection'a bildirir. SOAR'dan gelen URL bu betikle USTA
tarafına iletilir.

Kullanım:
    export USTA_API_KEY="..."
    python3 usta_referrer_report.py --dry-run https://sahte-site.example
    python3 usta_referrer_report.py https://sahte-site.example https://baska.example

--dry-run ile USTA'ya hiçbir istek GİTMEZ; yalnızca gönderilecek istek
(token maskelenmiş olarak) ekrana yazılır.
"""
import argparse
import json
import os
import sys
from urllib.parse import urlparse

import requests

ENDPOINT = "https://usta.prodaft.com/api/threat-stream/v4/brand-protection/referrers"
TIMEOUT = 30  # sn


def maskele(api_key):
    """Log/ekrana token'ın tamamını yazmamak için."""
    if not api_key:
        return "<YOK>"
    return "***" + api_key[-4:] if len(api_key) > 8 else "***"


def url_temizle(urls):
    """Boşlukları atar, tekrarları eler, http(s) olmayanları ayırır."""
    gecerli, gecersiz, goruldu = [], [], set()
    for u in urls:
        u = (u or "").strip()
        if not u or u in goruldu:
            continue
        goruldu.add(u)
        p = urlparse(u)
        if p.scheme in ("http", "https") and p.netloc:
            gecerli.append(u)
        else:
            gecersiz.append(u)
    return gecerli, gecersiz


def usta_referrer_report(urls, api_key, dry_run=False, verify=True, timeout=TIMEOUT):
    """
    URL'leri USTA'ya bildirir.

    Döner: {"ok": bool, "dry_run": bool, "sonuclar": {url: (bool, mesaj)}, "mesaj": str}
    ok=True yalnızca HTTP başarılıysa VE hiçbir URL için hata dönmediyse.
    Bilinmeyen/beklenmeyen yanıt hiçbir zaman "başarılı" sayılmaz.
    """
    gecerli, gecersiz, = url_temizle(urls)
    sonuclar = {u: (False, "geçersiz URL (http/https değil)") for u in gecersiz}

    if not gecerli:
        return {"ok": False, "dry_run": dry_run, "sonuclar": sonuclar,
                "mesaj": "bildirilecek geçerli URL yok"}

    payload = {"urls": gecerli}

    if dry_run:
        print("[DRY-RUN] İstek GÖNDERİLMEDİ. Gönderilecek istek:")
        print("  POST   ", ENDPOINT)
        print("  Auth   : Bearer", maskele(api_key))
        print("  TLS    :", "doğrulanır" if verify is True else "doğrulama: {}".format(verify))
        print("  Body   :", json.dumps(payload, ensure_ascii=False))
        for u in gecerli:
            sonuclar[u] = (True, "dry-run: gönderilmedi")
        return {"ok": all(ok for ok, _ in sonuclar.values()), "dry_run": True,
                "sonuclar": sonuclar,
                "mesaj": "dry-run tamamlandı, USTA'ya istek atılmadı"}

    if not api_key:
        return {"ok": False, "dry_run": False, "sonuclar": sonuclar,
                "mesaj": "API anahtarı yok (USTA_API_KEY ya da --api-key)"}

    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Authorization": "Bearer " + api_key,
    }
    try:
        r = requests.post(ENDPOINT, json=payload, headers=headers,
                          verify=verify, timeout=timeout)
    except requests.exceptions.SSLError as e:
        return {"ok": False, "dry_run": False, "sonuclar": sonuclar,
                "mesaj": "TLS hatası (sertifika doğrulanamadı): {}".format(e)}
    except requests.exceptions.RequestException as e:
        return {"ok": False, "dry_run": False, "sonuclar": sonuclar,
                "mesaj": "istek hatası: {}".format(e)}

    # Kimlik / yetki sorunları açıkça ayrılır.
    if r.status_code in (401, 403):
        return {"ok": False, "dry_run": False, "sonuclar": sonuclar,
                "mesaj": "yetki hatası HTTP {} (token geçersiz ya da yetkisiz)".format(r.status_code)}
    if not r.ok:
        return {"ok": False, "dry_run": False, "sonuclar": sonuclar,
                "mesaj": "HTTP {}: {}".format(r.status_code, r.text[:200])}

    try:
        veri = r.json()
    except ValueError:
        return {"ok": False, "dry_run": False, "sonuclar": sonuclar,
                "mesaj": "HTTP {} ama yanıt JSON değil: {}".format(r.status_code, r.text[:200])}

    hatalar = veri.get("errors") if isinstance(veri, dict) else None
    if hatalar is not None and not isinstance(hatalar, dict):
        return {"ok": False, "dry_run": False, "sonuclar": sonuclar,
                "mesaj": "beklenmeyen yanıt biçimi (errors dict değil): {}".format(str(veri)[:200])}

    hatalar = hatalar or {}
    for u in gecerli:
        h = hatalar.get(u)
        if h:
            sonuclar[u] = (False, str(h[0] if isinstance(h, list) else h))
        else:
            sonuclar[u] = (True, "report edildi")

    hepsi_ok = all(ok for ok, _ in sonuclar.values())
    return {"ok": hepsi_ok, "dry_run": False, "sonuclar": sonuclar,
            "mesaj": "tamamlandı" if hepsi_ok else "bazı URL'ler bildirilemedi"}


def main():
    ap = argparse.ArgumentParser(description="USTA phishing referrer bildirimi")
    ap.add_argument("urls", nargs="+", help="bildirilecek phishing/referrer URL'leri")
    ap.add_argument("--api-key", default=os.environ.get("USTA_API_KEY"),
                    help="USTA API anahtarı (varsayılan: USTA_API_KEY ortam değişkeni)")
    ap.add_argument("--dry-run", action="store_true",
                    help="isteği GÖNDERME, yalnızca ne gideceğini göster")
    ap.add_argument("--ca-bundle", help="kurum proxy'si için CA sertifika dosyası (.pem)")
    ap.add_argument("--insecure", action="store_true",
                    help="TLS doğrulamasını kapat (önerilmez, yalnızca test)")
    a = ap.parse_args()

    if a.insecure:
        verify = False
        print("UYARI: TLS doğrulaması kapalı!", file=sys.stderr)
    elif a.ca_bundle:
        verify = a.ca_bundle
    else:
        verify = True

    sonuc = usta_referrer_report(a.urls, a.api_key, dry_run=a.dry_run, verify=verify)
    for u, (ok, msg) in sonuc["sonuclar"].items():
        print("[{}] {} -> {}".format("OK" if ok else "HATA", u, msg))
    print(sonuc["mesaj"])
    sys.exit(0 if sonuc["ok"] else 1)


if __name__ == "__main__":
    main()
