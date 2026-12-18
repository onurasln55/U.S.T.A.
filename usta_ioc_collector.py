#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""
Simple script to create a new incident.
"""
from __future__ import print_function
import os
import time
import logging
import datetime
from collections import deque
import resilient

logging.basicConfig()

# McAfee TIE / OpenDXL provizyon dosyanizin yolu.
# OpenDXL cli ile uretilen dxlclient.config dosyasini buraya gosterin.
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DXL_CONFIG_FILE = os.path.join(BASE_DIR, "dxlclient.config")
LOG_FILE = os.path.join(BASE_DIR, "usta.log")

# VirusTotal v3 API dogrulama ayarlari.
# Hash'ler TIE'a yazilmadan once VirusTotal'de teyit edilir.
# Ucretsiz anahtarlarda limit anahtar basina 4 istek/dk (ve 500 istek/gun).
# Asagiya birden fazla anahtar girildiginde istekler anahtarlar arasinda
# donusumlu (round-robin) dagitilir; 5 ucretsiz anahtar ile ~20 istek/dk.
VIRUSTOTAL_API_KEYS = [
    
    
]
VT_MALICIOUS_THRESHOLD = 3   # bu kadar veya daha fazla motor 'malicious' derse zararli sayilir
VT_PER_KEY_RPM = 4           # anahtar basina dakikalik istek limiti (ucretsiz plan)
VT_RATE_WINDOW = 60          # limit penceresi (sn)
VT_RATE_MARGIN = 2           # pencereye eklenen guvenlik payi (sn)
VT_429_COOLDOWN = 60         # 429 alan anahtarin dinlendirilme suresi (sn)
VT_KEY_DISABLE = 3600        # gunluk kotasi bitmis / gecersiz anahtarin dinlendirilme suresi (sn)
VT_MAX_RETRY = 3             # bir hash icin baska anahtarlarla kac kez yeniden denenecek
VT_MAX_WAIT = 300            # tum anahtarlar mesgulken beklenecek azami sure (sn)


def vt_anahtar_maskele(api_key):
    """Log'a anahtarin tamamini yazmamak icin son 6 karakterini doner."""
    return "***" + api_key[-6:]


class VirusTotalAnahtarHavuzu(object):
    """
    Birden fazla VirusTotal anahtarini donusumlu (round-robin) kullanir.
    Her anahtar icin son VT_RATE_WINDOW saniyedeki istek zamanlarini tutar;
    bir anahtar dakikalik limitine ulastiysa siradaki musait anahtara gecer.
    Hicbir anahtar musait degilse, en erken bosalacak anahtar icin sadece
    gerektigi kadar bekler (sabit sleep'e gore cok daha hizli).
    """

    def __init__(self, keys, per_key_rpm=VT_PER_KEY_RPM, window=VT_RATE_WINDOW):
        # Doldurulmamis ornek anahtarlar havuza alinmaz.
        self.keys = [k for k in keys if k and not k.startswith("BURAYA_")]
        self.per_key_rpm = per_key_rpm
        self.window = window
        self.istek_zamanlari = dict((k, deque()) for k in self.keys)
        self.bekleme_bitisi = dict((k, 0.0) for k in self.keys)
        self.sonraki = 0

    def _musait_olma_zamani(self, key, simdi):
        """Anahtarin ne zaman tekrar kullanilabilecegini doner (epoch sn)."""
        zamanlar = self.istek_zamanlari[key]
        while zamanlar and simdi - zamanlar[0] >= self.window:
            zamanlar.popleft()
        if len(zamanlar) < self.per_key_rpm:
            hazir = simdi
        else:
            # Penceredeki en eski istek dusunce yeni istek hakki acilir.
            hazir = zamanlar[0] + self.window + VT_RATE_MARGIN
        return max(hazir, self.bekleme_bitisi[key])

    def anahtar_al(self):
        """
        Kullanilabilir bir anahtar doner ve istegi anahtarin penceresine isler.
        Havuz bossa veya bekleme VT_MAX_WAIT'i asiyorsa None doner.
        """
        if not self.keys:
            return None
        while True:
            simdi = time.time()
            en_erken = None
            # Her cagrida bir sonraki anahtardan taramaya baslar (round-robin).
            for i in range(len(self.keys)):
                idx = (self.sonraki + i) % len(self.keys)
                key = self.keys[idx]
                hazir = self._musait_olma_zamani(key, simdi)
                if hazir <= simdi:
                    self.sonraki = (idx + 1) % len(self.keys)
                    self.istek_zamanlari[key].append(simdi)
                    return key
                if en_erken is None or hazir < en_erken:
                    en_erken = hazir

            bekle = en_erken - simdi
            if bekle > VT_MAX_WAIT:
                # Muhtemelen tum anahtarlarin gunluk kotasi bitti; beklemeden cikilir.
                return None
            bekle = max(bekle, 0.5)
            print("VT: tum anahtarlar limitte, {:.1f} sn bekleniyor...".format(bekle))
            time.sleep(bekle)

    def dinlendir(self, key, saniye):
        """429 / kota bitimi durumunda anahtari belirtilen sure devre disi birakir."""
        if key in self.bekleme_bitisi:
            self.bekleme_bitisi[key] = max(self.bekleme_bitisi[key], time.time() + saniye)


vt_havuz = VirusTotalAnahtarHavuzu(VIRUSTOTAL_API_KEYS)


class ExampleArgumentParser(resilient.ArgumentParser):
    """Arguments for this command-line application, extending the standard Resilient arguments"""

    def __init__(self, config_file=None):
        super(ExampleArgumentParser, self).__init__(config_file=config_file)


def main():
    """
    program main
    """

    logWriter = open(LOG_FILE, "a")

    now =datetime.datetime.utcnow()
    start = now - datetime.timedelta(minutes=5)
    start = start.strftime("%Y-%m-%dT%H:%M:00")
    end = now.strftime("%Y-%m-%dT%H:%M:00")

    def usta_ip_for_malicious_url(start,end):#malicious urllerin ip adresleri getirmektedir.
        import requests
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        url = "https://usta.prodaft.com/api/threat-stream/v4/security-intelligence/ioc/malicious-urls"
        querystring = {"size":"100","start": start,"end":end,"is_domain":"false"}
        headers = {
            "Accept": "application/json",
            "Authorization": "Bearer "
        }

        response = requests.get(url, headers=headers, params=querystring,verify=False)
        result=response.json()
        sayac=0
        sonuc=[]
        while True:
            try:
                malicious_url=result['results'][sayac]['host']#is_domain true false eklenecek.
                sonuc.append(malicious_url)
                sayac+=1
            except:
                return sonuc

    def usta_malicious_url_is_domain_true(start,end):#malicious urllerin ip adresleri getirmektedir.
        import requests
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        url = "https://usta.prodaft.com/api/threat-stream/v4/security-intelligence/ioc/malicious-urls"
        querystring = {"size":"100","start": start,"end":end,"is_domain":"true"}
        headers = {
            "Accept": "application/json",
            "Authorization": "Bearer "
        }

        response = requests.get(url, headers=headers, params=querystring,verify=False)
        result=response.json()
        sayac=0
        sonuc=[]
        while True:
            try:
                malicious_url=result['results'][sayac]['host']#is_domain true false eklenecek.
                sonuc.append(malicious_url)
                sayac+=1
            except:
                return sonuc

    def usta_malicious_hash(start,end):
        import requests
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

        url = "https://usta.prodaft.com/api/threat-stream/v4/security-intelligence/ioc/malware-hashes"
        querystring = {"size":"100","start": start,"end":end}

        headers = {
            "Accept": "application/json",
            "Authorization": "Bearer "
        }

        response = requests.get(url, headers=headers, params=querystring,verify=False)
        result = response.json()
        sayac = 0
        #sonuc="Hash sha256,Hash sha1,Hash md5"
        sonuc=[]
        while True:
            try:
                hash_sha256 = result['results'][sayac]['hashes']['sha256']
                hash_sha1 = result['results'][sayac]['hashes']['sha1']
                hash_md5 = result['results'][sayac]['hashes']['md5']
                #sonuc = sonuc + "\n" + str(hash_sha256)+","+str(hash_sha1)+","+str(hash_md5)
                # TIE'in dosyayi dogru korele edebilmesi icin tum hash tiplerini topluyoruz.
                sonuc.append({"sha256": hash_sha256, "sha1": hash_sha1, "md5": hash_md5})
                sayac += 1
            except:
                return sonuc

    def usta_phising_sites(start,end):
        import requests
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

        url = "https://usta.prodaft.com/api/threat-stream/v4/security-intelligence/ioc/phishing-sites"

        querystring = {"size":"100","start": start,"end":end}

        headers = {
            "Accept": "application/json",
            "Authorization": "Bearer "
        }

        response = requests.get(url, headers=headers, params=querystring,verify=False)
        result = response.json()

        sayac = 0
        sonuc =[]
        while True:
            try:
                host = result['results'][sayac]['host']
                ip_adresses = result['results'][sayac]['ip_addresses']
                url = result['results'][sayac]['url']
                #sonuc = sonuc + "\n" + str(host) + "," + str(url) + "," + str(ip_adresses)
                sonuc.append(host)
                sayac += 1
            except:
                return sonuc

    def virustotal_hash_dogrula(h):
        """
        Verilen hash'i VirusTotal v3 API'de sorgular ve kac motorun 'malicious'
        dedigini doner. (malicious_sayisi, aciklama) tuple'i verir.
        Anahtar havuzundan sirayla anahtar alir; 429 alinirsa o anahtari
        dinlendirip baska bir anahtarla yeniden dener.
        Hata / bulunamama / rate-limit durumunda malicious_sayisi = -1 doner
        (gate mantiginda esigi gecemedigi icin TIE'a yazilmaz).
        """
        import requests
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

        # Sorgu onceligi: sha256 > sha1 > md5
        hash_deger = h.get("sha256") or h.get("sha1") or h.get("md5")
        if not hash_deger:
            return (-1, "hash degeri yok")

        vt_url = "https://www.virustotal.com/api/v3/files/{}".format(hash_deger)

        for deneme in range(VT_MAX_RETRY):
            api_key = vt_havuz.anahtar_al()
            if api_key is None:
                return (-1, "kullanilabilir VT anahtari yok (havuz bos veya tum kotalar bitti)")

            headers = {"x-apikey": api_key, "Accept": "application/json"}
            try:
                response = requests.get(vt_url, headers=headers, verify=False, timeout=30)
            except Exception as e:
                return (-1, "VT istek hatasi: {}".format(e))

            if response.status_code == 200:
                try:
                    stats = response.json()["data"]["attributes"]["last_analysis_stats"]
                    malicious = stats.get("malicious", 0)
                    return (malicious, "malicious={}, suspicious={}, anahtar={}".format(
                        malicious, stats.get("suspicious", 0), vt_anahtar_maskele(api_key)))
                except Exception as e:
                    return (-1, "VT yanit ayristirma hatasi: {}".format(e))

            if response.status_code == 404:
                return (0, "VT'de bulunamadi")

            if response.status_code == 429:
                # Bu anahtar limite takildi; dinlendirip siradaki anahtarla devam.
                vt_havuz.dinlendir(api_key, VT_429_COOLDOWN)
                logWriter.write("VT 429 - anahtar {} {} sn dinlendiriliyor\n".format(
                    vt_anahtar_maskele(api_key), VT_429_COOLDOWN))
                continue

            if response.status_code in (401, 403):
                # Gecersiz anahtar veya gunluk kota bitmis; uzun sure devre disi.
                vt_havuz.dinlendir(api_key, VT_KEY_DISABLE)
                logWriter.write("VT HTTP {} - anahtar {} devre disi birakildi\n".format(
                    response.status_code, vt_anahtar_maskele(api_key)))
                continue

            return (-1, "VT HTTP {}".format(response.status_code))

        return (-1, "VT rate limit: {} denemede sonuc alinamadi".format(VT_MAX_RETRY))

    def tie_hash_reputation_gonder(hash_list):
        """
        USTA'dan gelen zararli hash'leri McAfee TIE'a OpenDXL uzerinden
        'Known Malicious' reputation'i ile yazar. Bu islem hash'i dogrudan
        engellemez; TIE reputation deposunda zararli olarak isaretler
        (asil aksiyon TIE'a entegre endpoint policy tarafindan verilir).
        """
        try:
            from dxlclient.client import DxlClient
            from dxlclient.client_config import DxlClientConfig
            from dxltieclient import TieClient
            from dxltieclient.constants import HashType, TrustLevel
        except ImportError:
            mesaj = "dxlclient / dxltieclient kurulu degil. TIE'a hash yazilamadi.\n"
            print(mesaj)
            logWriter.write(mesaj)
            return

        try:
            config = DxlClientConfig.create_dxl_config_from_file(DXL_CONFIG_FILE)
        except Exception as e:
            mesaj = "DXL config okunamadi ({}): {}\n".format(DXL_CONFIG_FILE, e)
            print(mesaj)
            logWriter.write(mesaj)
            return

        try:
            with DxlClient(config) as dxl_client:
                dxl_client.connect()
                tie_client = TieClient(dxl_client)

                for h in hash_list:
                    try:
                        hashes = {}
                        if h.get("md5"):
                            hashes[HashType.MD5] = h["md5"]
                        if h.get("sha1"):
                            hashes[HashType.SHA1] = h["sha1"]
                        if h.get("sha256"):
                            hashes[HashType.SHA256] = h["sha256"]
                        if not hashes:
                            continue

                        # Enterprise override reputation'ini Known Malicious yapar.
                        tie_client.set_file_reputation(
                            TrustLevel.KNOWN_MALICIOUS,
                            hashes,
                            filename="USTA-IOC",
                            comment="USTA istihbarati - zararli olarak raporlandi"
                        )
                        kayit = h.get("sha256") or h.get("sha1") or h.get("md5")
                        logWriter.write("TIE'a zararli hash yazildi: {}\n".format(kayit))
                        print("TIE'a zararli hash yazildi: {}".format(kayit))
                    except Exception as e:
                        logWriter.write("TIE hash yazilamadi ({}): {}\n".format(h, e))
        except Exception as e:
            mesaj = "TIE baglantisi kurulamadi: {}\n".format(e)
            print(mesaj)
            logWriter.write(mesaj)

    def artifact_ekle(inc_id,ips,domain):
        parser = ExampleArgumentParser(config_file=resilient.get_config_file())
        opts = parser.parse_args()
        import requests
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        # Create SimpleClient for a REST connection to the Resilient services
        rest_client = resilient.get_client(opts)
        post_rule_query = "/incidents/{0}/artifacts".format(inc_id)
        try:    # ip ekleme
            for ip in ips:
                jdata_artifact = {"description": "USTA istihbaratı Zararlı ip","type": 1124, "value": str(ip)}
                post_add_rule_artifact = rest_client.post(post_rule_query, jdata_artifact)
        except:
            pass   

        try:    # domain
            for  d in domain:
                jdata_artifact = {"description": "USTA istihbaratı","type": 1126, "value": str(d)}
                post_add_rule_artifact = rest_client.post(post_rule_query, jdata_artifact)
        except:
            pass

        # NOT: hash artifact'lari artik burada yazilmiyor; hash'ler McAfee TIE'a
        # tie_hash_reputation_gonder() ile yaziliyor.

    domain = usta_malicious_url_is_domain_true(start,end)
    hashs = usta_malicious_hash(start,end)
    ips = usta_ip_for_malicious_url(start,end)


    #print("domain:", domain)
    print("ips:", ips)
    print("hashs:", hashs)

    # --- Hash'ler once VirusTotal ile teyit edilir, teyit edilenler McAfee TIE'a yazilir ---
    # (QRadar/Resilient'e DEGIL; IP ve URL/domain'e dokunulmaz)
    if hashs != []:
        dogrulanmis_hashler = []
        for h in hashs:
            hash_kayit = h.get("sha256") or h.get("sha1") or h.get("md5")
            malicious, aciklama = virustotal_hash_dogrula(h)
            if malicious >= VT_MALICIOUS_THRESHOLD:
                dogrulanmis_hashler.append(h)
                logWriter.write("VT teyit ETTI ({}): {} -> TIE'a yazilacak\n".format(hash_kayit, aciklama))
                print("VT teyit ETTI ({}): {}".format(hash_kayit, aciklama))
            else:
                logWriter.write("VT teyit ETMEDI ({}): {} -> atlandi\n".format(hash_kayit, aciklama))
                print("VT teyit ETMEDI ({}): {} -> atlandi".format(hash_kayit, aciklama))
            # Istekler arasi bekleme gerekmiyor; anahtar havuzu (vt_havuz) her
            # anahtarin 4 istek/dk limitini takip edip gerekirse kendisi bekliyor.

        if dogrulanmis_hashler != []:
            tie_hash_reputation_gonder(dogrulanmis_hashler)

    # --- IP ve URL/domain Resilient/QRadar akisinda kalir ---
    parser = ExampleArgumentParser(config_file=resilient.get_config_file())
    opts = parser.parse_args()

    # Create SimpleClient for a REST connection to the Resilient services
    client = resilient.get_client(opts)

    # Discovered Date will be set to the current time
    time_now = int(time.time() * 1000)
    now =datetime.datetime.now()
    formatted_time = now.strftime("%Y-%m-%dT%H:%M:00")
    # Construct the basic incident DTO that will be posted
    new_incident = {"name": "USTA Data Incident - " + str(formatted_time),
                    "description": "Usta uzerinden bildirilen ip degerleri gelmektedir. (hash degerleri McAfee TIE'a yazilmaktadir)",
                    "discovered_date": time_now,
                    "properties":{"usta_malicious_ips":str(ips)}
                    }#,"usta_malicious_url":str(domain)

    import requests
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    if domain!=[] or ips!=[]:
        try:
            uri = '/incidents'

            # Create the incident
            incident = client.post(uri, new_incident)

            inc_id = incident["id"]
            logWriter.write(" {}, {},Created incident: {}\n".format(start,end,inc_id))
            print("Created incident {}".format(inc_id))
            try:
                artifact_ekle(inc_id,ips,domain)
            except Exception as e:
                print("Hata aldık. artifact yazılamadı.")
                logWriter.write("Hata aldık. artifact yazılamadı.")
        except resilient.SimpleHTTPException as ecode:
            print("create failed : {}".format(ecode))
            logWriter.write("create failed : {}".format(ecode))
    elif hashs != []:
        # Sadece hash geldi; TIE'a yazildi, incident acilmadi.
        logWriter.write( f"{start} , {end} , Sadece hash geldi, TIE'a yazildi. {hashs}\n")
    else:
        logWriter.write( f"{start} , {end} , Ustaya yeni veri gelmemiştir.\n")
        pass












if __name__ == "__main__":
    main()










