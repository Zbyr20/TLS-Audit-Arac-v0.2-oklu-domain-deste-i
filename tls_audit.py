#!/usr/bin/env python3
"""
TLS Audit Tool v0.3.2
Bir veya birden fazla domain için TLS/HTTPS güvenlik denetimi yapar.

Kontroller:
  - TLS versiyonu
  - Cipher suite
  - Sertifika bilgileri ve son kullanma tarihi
  - HTTP güvenlik başlıkları (headers) — v0.2: `requests` ile tespit,
    eksik kritik başlıklar "uyarı" olarak işaretlenir
  - v0.3: Çoklu domain — aynı anda birden fazla site taranır (paralel),
    sonda karşılaştırmalı özet tablo yazdırılır

Gereksinim:
  pip install requests   (yalnızca header taraması için)

Kullanım:
  python3 tls_audit.py --domain example.com
  python3 tls_audit.py --domain example.com --json rapor.json
  python3 tls_audit.py -d example.com github.com google.com
  python3 tls_audit.py --file domains.txt --workers 10 --json rapor.json
  python3 tls_audit.py -d example.com:8443          # 443 dışı port
  python3 tls_audit.py -d example.com > rapor.txt   # dosyaya yönlendirme (renksiz, UTF-8)

Çıkış kodu: tüm domainler taranabildiyse 0, en az birinde hata varsa 1.
"""

import ssl
import socket
import argparse
import json
import os
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

__version__ = "0.3.2"

# ── Renkli terminal çıktısı ──────────────────────────────────────
# ANSI renk kodları — terminalde renkli tablo yazdırmak için kullanılır.
# Her renk bir escape sequence: \033[XXm formatında.
class Colors:
    GREEN  = "\033[92m"   # Güvenli / iyi sonuç
    YELLOW = "\033[93m"   # Uyarı
    RED    = "\033[91m"   # Tehlikeli / kötü sonuç
    CYAN   = "\033[96m"   # Başlık / bilgi
    BOLD   = "\033[1m"    # Kalın yazı
    RESET  = "\033[0m"    # Rengi sıfırla (normal yazıya dön)


# Renkler yalnızca gerçek bir terminale yazarken açılır (bkz. configure_output).
# Çıktı dosyaya / başka programa yönlendirilince ANSI kodları ("\033[92m")
# metnin içine çöp karakter olarak karışır.
USE_COLOR = True


def colored(text, color):
    """Metni verilen renkle sarar (renk kapalıysa olduğu gibi döndürür)."""
    if not USE_COLOR:
        return str(text)
    return f"{color}{text}{Colors.RESET}"


def configure_output(stream=None):
    """
    Çıktı akışını hazırlar; renk kullanılıp kullanılmayacağını döndürür.

    Windows'ta `python tls_audit.py -d x > rapor.txt` yapıldığında stdout
    terminal değil dosyadır ve Python onu sistem kod sayfasıyla (Türkçe
    Windows'ta cp1254) açar. cp1254'te ✓ ⚠ ⏳ ✗ karakterleri yoktur →
    ilk print() UnicodeEncodeError ile çöker, tarama hiç başlamaz.
    Çözüm: terminal değilse UTF-8'e geç; terminalse kodlanamayan
    karakteri "?" yap ama asla çökme.

    Renk: terminal değilse veya NO_COLOR ortam değişkeni varsa kapalı
    (https://no-color.org).
    """
    global USE_COLOR
    stream = stream if stream is not None else sys.stdout
    try:
        is_tty = stream.isatty()
    except (AttributeError, ValueError):
        is_tty = False

    if hasattr(stream, "reconfigure"):
        try:
            if is_tty:
                stream.reconfigure(errors="replace")
            else:
                stream.reconfigure(encoding="utf-8", errors="replace")
        except (OSError, ValueError):
            pass  # akış yeniden yapılandırılamıyorsa olduğu gibi kullan

    USE_COLOR = is_tty and "NO_COLOR" not in os.environ
    return USE_COLOR


# ── TLS Bağlantısı ───────────────────────────────────────────────
def check_tls(domain, port=443):
    """
    Domain'e SSL/TLS bağlantısı kurar ve bilgileri döndürür.

    ssl.create_default_context() → Python'un yerleşik SSL modülünü kullanarak
    güvenli bir bağlantı bağlamı (context) oluşturur. Bu context, hangi TLS
    versiyonlarının kabul edileceğini ve sertifika doğrulamasını yönetir.

    wrap_socket() → normal bir TCP soketini SSL/TLS katmanıyla sarar.
    Böylece bağlantı şifreli hale gelir ve sertifika bilgilerine erişiriz.
    """
    result = {
        "domain": domain,
        "port": port,
        "tls_version": None,
        "cipher_suite": None,
        "cipher_bits": None,
        "certificate": {},
        "cert_days_left": None,
        "headers": {},           # v0.2: her başlık için {present, value, status, ...}
        "header_warnings": [],   # v0.2: eksik kritik başlıkların listesi
        "header_error": None,    # v0.2: header taramasında oluşan hata (varsa)
        "final_url": None,       # v0.2: yönlendirmeler sonrası ulaşılan URL
        "http_status": None,     # v0.2: HTTP yanıt kodu
        "errors": []
    }

    try:
        # SSL context oluştur — sertifika doğrulaması varsayılan olarak açık
        context = ssl.create_default_context()

        # TCP soketi aç (timeout 10 saniye — sunucu yanıt vermezse beklemekten kurtarır)
        with socket.create_connection((domain, port), timeout=10) as sock:
            # Soketi SSL ile sar — TLS handshake burada gerçekleşir
            with context.wrap_socket(sock, server_hostname=domain) as ssock:

                # ── TLS Versiyonu ──
                # ssock.version() → bağlantıda kullanılan protokolü döndürür
                # Örnek: "TLSv1.3", "TLSv1.2"
                result["tls_version"] = ssock.version()

                # ── Cipher Suite ──
                # ssock.cipher() → (cipher_adı, protokol, bit_sayısı) tuple döndürür
                # Cipher suite = şifreleme algoritması + anahtar değişim yöntemi kombinasyonu
                cipher_info = ssock.cipher()
                result["cipher_suite"] = cipher_info[0]  # ör: "TLS_AES_256_GCM_SHA384"
                result["cipher_bits"]  = cipher_info[2]   # ör: 256

                # ── Sertifika Bilgileri ──
                # getpeercert() → sunucunun X.509 sertifikasını dict olarak döndürür
                cert = ssock.getpeercert()
                not_after = cert.get("notAfter", "")  # Sertifikanın bitiş tarihi (string)

                # Tarihi parse et — ssl modülü "%b %d %H:%M:%S %Y GMT" formatında verir
                expiry_date = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                expiry_date = expiry_date.replace(tzinfo=timezone.utc)
                days_left   = (expiry_date - datetime.now(timezone.utc)).days

                result["certificate"] = {
                    "subject": dict(x[0] for x in cert.get("subject", ())),
                    "issuer": dict(x[0] for x in cert.get("issuer", ())),
                    "serial": cert.get("serialNumber", ""),
                    "not_before": cert.get("notBefore", ""),
                    "not_after": not_after,
                    "san": [entry[1] for entry in cert.get("subjectAltName", ())]
                }
                result["cert_days_left"] = days_left

    except ssl.SSLCertVerificationError as e:
        # e.verify_message kısa ve okunur ("certificate has expired" gibi);
        # str(e) ise uzun OpenSSL metni. Varsa kısa olanı göster.
        reason = getattr(e, "verify_message", None) or str(e)
        result["errors"].append(f"Sertifika doğrulama hatası: {reason}")
        # v0.3.2: Doğrulama başarısız olsa da sertifikanın tarihlerini oku.
        # "Süresi dolmuş" ile "kendinden imzalı" çok farklı sorunlar; kullanıcı
        # hangisi olduğunu ve kaç gün geçtiğini görmeli.
        _fill_unverified_cert(result, domain, port)
    except socket.timeout:
        result["errors"].append(f"{domain}:{port} bağlantı zaman aşımı (10s)")
    except socket.gaierror:
        result["errors"].append(f"{domain} DNS çözümlenemedi")
    except ConnectionRefusedError:
        result["errors"].append(f"{domain}:{port} bağlantı reddedildi")
    except Exception as e:
        result["errors"].append(f"Beklenmeyen hata: {e}")

    return result


# ── Doğrulanamayan sertifikanın tarihleri (v0.3.2) ───────────────
# Sertifika doğrulaması kapalıyken (CERT_NONE) ssl.getpeercert() boş dict
# döndürür; yalnızca getpeercert(binary_form=True) ham DER baytlarını verir.
# Ek paket (cryptography) gerektirmemek için X.509'un sadece "validity"
# alanına kadar olan kısmını elle okuyoruz.
#
# X.509 yapısı (ASN.1, RFC 5280 §4.1):
#   Certificate ::= SEQUENCE {
#     tbsCertificate SEQUENCE {
#       [0] version          (isteğe bağlı, etiket 0xA0)
#       serialNumber INTEGER
#       signature    SEQUENCE
#       issuer       SEQUENCE
#       validity     SEQUENCE { notBefore Time, notAfter Time }   ← bize lazım olan
#       ...
#
# DER'de her alan TLV'dir: Tag (1 bayt) + Length + Value.
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun",
           "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def _der_read(data, pos):
    """pos'taki TLV'yi okur → (tag, değerin_başı, değerin_sonu)."""
    if pos + 2 > len(data):
        raise ValueError("DER: beklenmeyen veri sonu")
    tag = data[pos]
    length = data[pos + 1]
    pos += 2
    if length & 0x80:
        # Uzun biçim: alt 7 bit, uzunluğun kaç bayt olduğunu söyler.
        n = length & 0x7F
        if n == 0 or n > 4 or pos + n > len(data):
            raise ValueError("DER: geçersiz uzunluk")
        length = int.from_bytes(data[pos:pos + n], "big")
        pos += n
    end = pos + length
    if end > len(data):
        raise ValueError("DER: uzunluk veriden büyük")
    return tag, pos, end


def _der_time(tag, raw):
    """UTCTime (0x17, YYMMDDHHMMSSZ) veya GeneralizedTime (0x18, YYYYMMDDHHMMSSZ)."""
    text = raw.decode("ascii")
    if tag == 0x17:
        year = int(text[:2])
        # RFC 5280: YY >= 50 → 19YY, YY < 50 → 20YY
        text = ("19" if year >= 50 else "20") + text
    elif tag != 0x18:
        raise ValueError(f"DER: tarih bekleniyordu, etiket 0x{tag:02x}")
    if not text.endswith("Z") or len(text) != 15:
        raise ValueError(f"DER: desteklenmeyen tarih biçimi {raw!r}")
    return datetime.strptime(text, "%Y%m%d%H%M%SZ").replace(tzinfo=timezone.utc)


def parse_der_validity(der):
    """DER sertifikadan (not_before, not_after) datetime çifti döndürür."""
    SEQ = 0x30
    tag, start, _ = _der_read(der, 0)                 # Certificate
    if tag != SEQ:
        raise ValueError("DER: sertifika SEQUENCE değil")
    tag, pos, tbs_end = _der_read(der, start)         # tbsCertificate
    if tag != SEQ:
        raise ValueError("DER: tbsCertificate SEQUENCE değil")

    tag, _, end = _der_read(der, pos)
    if tag == 0xA0:                                   # [0] version varsa atla
        pos = end
    for _ in range(3):                                # serial, signature, issuer
        _, _, pos = _der_read(der, pos)

    tag, pos, validity_end = _der_read(der, pos)      # validity
    if tag != SEQ or validity_end > tbs_end:
        raise ValueError("DER: validity bulunamadı")
    tag, s, e = _der_read(der, pos)
    not_before = _der_time(tag, der[s:e])
    tag, s, e = _der_read(der, e)
    not_after = _der_time(tag, der[s:e])
    return not_before, not_after


def format_cert_time(dt):
    """ssl.getpeercert() ile aynı biçim: 'Dec  6 00:00:00 2026 GMT'.
    %b yerel dile göre değişebildiği için ay adları elle yazılır."""
    return f"{_MONTHS[dt.month - 1]} {dt.day:2d} {dt:%H:%M:%S} {dt.year} GMT"


def days_until(expiry, now=None):
    """Bitişe kalan tam gün (aşağı yuvarlanır; 0 = 24 saatten az kaldı)."""
    now = now or datetime.now(timezone.utc)
    return (expiry - now).days


def fetch_unverified_cert_der(domain, port=443, timeout=10):
    """Doğrulama YAPMADAN bağlanıp sunucunun sertifikasını ham DER olarak alır.
    Yalnızca tarihleri raporlamak için; bu bağlantı üzerinden veri gönderilmez."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with socket.create_connection((domain, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=domain) as ssock:
            return ssock.getpeercert(binary_form=True)


def _fill_unverified_cert(result, domain, port):
    """Doğrulama hatasında sertifika tarihlerini sonuca ekler; başaramazsa sessiz kalır
    (asıl hata zaten result['errors'] içinde)."""
    try:
        der = fetch_unverified_cert_der(domain, port)
        if not der:
            return
        not_before, not_after = parse_der_validity(der)
    except (OSError, ValueError):
        return
    result["certificate"] = {
        "not_before": format_cert_time(not_before),
        "not_after": format_cert_time(not_after),
        "verified": False,
    }
    result["cert_days_left"] = days_until(not_after)


# ── HTTP Güvenlik Başlıkları ──────────────────────────────────────
# İncelenen güvenlik başlıkları ve kısa açıklamaları.
SECURITY_HEADERS = {
    "Strict-Transport-Security": "HSTS — tarayıcıyı yalnızca HTTPS kullanmaya zorlar",
    "Content-Security-Policy":   "CSP — XSS ve veri enjeksiyonuna karşı kaynak kısıtlaması",
    "X-Frame-Options":           "Clickjacking (iframe) koruması",
    "X-Content-Type-Options":    "MIME type sniffing koruması",
    "X-XSS-Protection":          "Eski tarayıcılarda XSS filtresi (modern tarayıcıda CSP tercih edilir)",
    "Referrer-Policy":           "Referrer bilgisinin paylaşım politikası",
    "Permissions-Policy":        "Tarayıcı API erişim kısıtlaması (kamera, mikrofon, konum)",
}

# Eksikliği "uyarı" sayılan kritik başlıklar (v0.2 görev kapsamı):
# HSTS, CSP, X-Frame-Options, X-Content-Type-Options
CRITICAL_HEADERS = {
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
}


def check_headers(domain, port=443):
    """
    HTTPS üzerinden HTTP güvenlik başlıklarını çeker ve değerlendirir. (v0.2)

    v0.1'de http.client kullanılıyordu; v0.2 ile `requests` kütüphanesine geçildi:
    - Yönlendirmeleri (301/302) otomatik takip eder → son yanıtın başlıklarını okur
    - Başlık erişimi büyük/küçük harfe duyarsız (CaseInsensitiveDict)
    - Zaman aşımı, SSL ve bağlantı hatalarını tek çatı altında yönetir

    Her başlık için sonuç:
      present : başlık yanıtta var mı (bool)
      value   : başlığın değeri (yoksa None)
      status  : "ok"    → başlık mevcut
                "uyarı" → kritik başlık eksik (HSTS/CSP/X-Frame-Options/X-Content-Type-Options)
                "eksik" → kritik olmayan başlık eksik (bilgi amaçlı)

    Dönüş: mevcut JSON raporuna entegre edilmek üzere yapılandırılmış dict.
    """
    import requests

    out = {
        "headers": {},        # başlık adı -> değerlendirme dict'i
        "warnings": [],       # eksik kritik başlıkların adları
        "final_url": None,    # yönlendirmeler sonrası nihai URL
        "http_status": None,  # HTTP yanıt kodu
        "error": None,        # tarama sırasında oluşan hata mesajı
    }

    try:
        # 443 dışında bir port verilmişse URL'ye ekle
        base = f"https://{format_target(domain, port)}"
        # GET + allow_redirects → yönlendirme yapan siteler için nihai başlıkları alırız.
        resp = requests.get(
            f"{base}/",
            timeout=10,
            allow_redirects=True,
            headers={"User-Agent": f"TLS-Audit-Tool/{__version__}"},
        )
        out["final_url"] = resp.url
        out["http_status"] = resp.status_code

        # Her güvenlik başlığını değerlendir
        for header, description in SECURITY_HEADERS.items():
            value = resp.headers.get(header)   # yoksa None döner
            present = value is not None
            is_critical = header in CRITICAL_HEADERS

            if present:
                status = "ok"
            elif is_critical:
                status = "uyarı"
                out["warnings"].append(header)
            else:
                status = "eksik"

            out["headers"][header] = {
                "present": present,
                "value": value,
                "status": status,
                "critical": is_critical,
                "description": description,
            }

    except requests.exceptions.SSLError as e:
        out["error"] = f"Header taraması — SSL hatası: {e}"
    except requests.exceptions.Timeout:
        out["error"] = f"Header taraması — {domain} zaman aşımı (10s)"
    except requests.exceptions.ConnectionError:
        out["error"] = f"Header taraması — {domain} bağlantı hatası"
    except requests.exceptions.RequestException as e:
        out["error"] = f"Header taraması — istek hatası: {e}"

    return out


# ── Terminal Çıktısı (Renkli Tablo) ──────────────────────────────
def print_days_left(days):
    """'Kalan Gün' satırı. days None ise hiçbir şey yazmaz."""
    if days is None:
        return
    if days > 30:
        print(f"    Kalan Gün      : {colored(f'{days} gün', Colors.GREEN)}")
    elif days > 0:
        print(f"    Kalan Gün      : {colored(f'{days} gün ⚠ yakında bitiyor!', Colors.YELLOW)}")
    elif days == 0:
        # timedelta.days aşağı yuvarlar: 0 = "24 saatten az kaldı", henüz geçerli.
        # Süresi gerçekten dolmuş sertifikada değer -1 veya daha küçüktür.
        print(f"    Kalan Gün      : {colored('24 saatten az ⚠ bugün bitiyor!', Colors.RED)}")
    else:
        print(f"    Kalan Gün      : {colored(f'SÜRESİ DOLMUŞ ({abs(days)} gün önce)', Colors.RED)}")


def print_report(result):
    """Sonuçları terminalde renkli tablo olarak yazdırır."""
    print()
    print(colored("=" * 60, Colors.CYAN))
    print(colored(f"  TLS Audit Raporu — {target_label(result)}", Colors.BOLD))
    print(colored("=" * 60, Colors.CYAN))

    # Hatalar varsa önce onları göster
    if result["errors"]:
        for err in result["errors"]:
            print(colored(f"  ✗ {err}", Colors.RED))
        # v0.3.2: Doğrulama başarısız olsa da tarihler okunabildiyse göster.
        cert = result.get("certificate") or {}
        if cert.get("not_after"):
            print(colored("\n  [ Sertifika (doğrulanamadı) ]", Colors.BOLD))
            print(f"    Bitiş Tarihi   : {cert['not_after']}")
            print_days_left(result.get("cert_days_left"))
        print()
        return

    # ── TLS Bilgileri ──
    print(colored("\n  [ TLS Bağlantısı ]", Colors.BOLD))

    # TLS versiyonu — 1.3 yeşil, 1.2 sarı, altı kırmızı
    tls = result["tls_version"]
    if tls and "1.3" in tls:
        print(f"    Protokol       : {colored(tls, Colors.GREEN)}")
    elif tls and "1.2" in tls:
        print(f"    Protokol       : {colored(tls, Colors.YELLOW)}")
    else:
        print(f"    Protokol       : {colored(tls or 'Bilinmiyor', Colors.RED)}")

    # Cipher suite ve bit gücü
    print(f"    Cipher Suite   : {result['cipher_suite']}")
    bits = result["cipher_bits"]
    if bits and bits >= 256:
        print(f"    Bit Gücü       : {colored(f'{bits} bit', Colors.GREEN)}")
    elif bits and bits >= 128:
        print(f"    Bit Gücü       : {colored(f'{bits} bit', Colors.YELLOW)}")
    else:
        print(f"    Bit Gücü       : {colored(f'{bits} bit' if bits else 'Bilinmiyor', Colors.RED)}")

    # ── Sertifika ──
    cert = result["certificate"]
    days = result["cert_days_left"]
    print(colored("\n  [ Sertifika ]", Colors.BOLD))
    print(f"    Konu (CN)      : {cert.get('subject', {}).get('commonName', 'N/A')}")
    print(f"    Veren (Issuer) : {cert.get('issuer', {}).get('organizationName', 'N/A')}")
    print(f"    Bitiş Tarihi   : {cert.get('not_after', 'N/A')}")

    print_days_left(days)

    # SAN listesi (Subject Alternative Names)
    san = cert.get("san", [])
    if san:
        print(f"    SAN            : {', '.join(san[:5])}")
        if len(san) > 5:
            print(f"                     ... ve {len(san) - 5} tane daha")

    # ── Güvenlik Başlıkları ──
    print(colored("\n  [ HTTP Güvenlik Başlıkları ]", Colors.BOLD))

    # Header taraması tamamen başarısızsa (bağlantı/SSL hatası) sebebi göster
    if result.get("header_error"):
        print(colored(f"    ✗ {result['header_error']}", Colors.RED))
    else:
        for header, info in result["headers"].items():
            if info["present"]:
                print(f"    {colored('✓ VAR  ', Colors.GREEN)} {header}")
                print(f"             {colored(info['value'], Colors.CYAN)}")
            elif info["status"] == "uyarı":
                # Kritik başlık eksik → uyarı
                print(f"    {colored('⚠ UYARI', Colors.YELLOW)} {header} "
                      f"{colored('(eksik — eklenmesi önerilir)', Colors.YELLOW)}")
            else:
                # Kritik olmayan başlık eksik → bilgi
                print(f"    {colored('✗ YOK  ', Colors.RED)} {header}")

        # Özet: kaç kritik başlık eksik
        warnings = result.get("header_warnings", [])
        if warnings:
            print(colored(
                f"\n    ⚠ {len(warnings)} kritik güvenlik başlığı eksik: {', '.join(warnings)}",
                Colors.YELLOW))
        else:
            print(colored("\n    ✓ Tüm kritik güvenlik başlıkları mevcut", Colors.GREEN))

    print(colored("\n" + "=" * 60, Colors.CYAN))
    print()


# ── JSON Çıktısı ─────────────────────────────────────────────────
def save_json(result, filepath):
    """Sonuçları JSON dosyasına kaydeder."""
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2, ensure_ascii=False)
    print(colored(f"  ✓ JSON rapor kaydedildi: {filepath}", Colors.GREEN))


# ── Çoklu Domain (v0.3) ──────────────────────────────────────────
DEFAULT_PORT = 443


def split_target(target):
    """
    "host" / "host:port" / "[IPv6]:port" → (host, port).

    rsplit(":") IPv6 adreslerini bozar ("::1" içinde zaten ":" var),
    o yüzden IPv6 + port köşeli parantezle yazılmalıdır: [::1]:8443.
    Geçersiz port → ValueError.
    """
    if target.startswith("["):
        host, sep, rest = target[1:].partition("]")
        if not sep or not host:
            raise ValueError(f"kapanmayan köşeli parantez: {target!r}")
        if not rest:
            return host, DEFAULT_PORT
        if not rest.startswith(":"):
            raise ValueError(f"']' sonrası beklenmeyen karakter: {target!r}")
        port_text = rest[1:]
    elif target.count(":") == 1:
        host, port_text = target.split(":")
    else:
        # ":" yok → yalnızca host. Birden fazla ":" → köşeli parantezsiz IPv6.
        return target, DEFAULT_PORT

    if not host:
        raise ValueError(f"host boş: {target!r}")
    if not port_text.isdigit() or not 1 <= int(port_text) <= 65535:
        raise ValueError(f"geçersiz port {port_text!r} (1-65535 olmalı): {target!r}")
    return host, int(port_text)


def format_target(host, port=DEFAULT_PORT):
    """(host, port) → kullanıcıya/URL'ye yazılacak hali; 443 yazılmaz."""
    shown = f"[{host}]" if ":" in host else host
    return shown if port == DEFAULT_PORT else f"{shown}:{port}"


def target_label(result):
    """Rapor ve özet tablo için 'example.com' ya da 'example.com:8443'."""
    return format_target(result["domain"], result.get("port", DEFAULT_PORT))


def normalize_domain(raw):
    """
    Kullanıcının yazdığı değeri taranacak hedefe çevirir.
    "https://Example.com/path"      → "example.com"
    "https://example.com:8443/x?y"  → "example.com:8443"
    "example.com:443"               → "example.com"   (varsayılan port yazılmaz)
    "user@example.com"              → "example.com"   (kullanıcı bilgisi atılır)
    Boş satır veya yorum (#) ise None döner; geçersiz port → ValueError.
    """
    value = raw.strip()
    if not value or value.startswith("#"):
        return None
    for prefix in ("https://", "http://"):
        if value.lower().startswith(prefix):
            value = value[len(prefix):]
    # Yol, sorgu ve parça kısmını at: "example.com/login?x=1#a" → "example.com"
    for sep in ("/", "?", "#"):
        value = value.split(sep, 1)[0]
    # Kullanıcı bilgisini at: "user:parola@example.com" → "example.com"
    value = value.rsplit("@", 1)[-1]
    if not value:
        return None
    host, port = split_target(value.lower())
    return format_target(host, port)


def load_domains_from_file(path):
    """
    Her satırda bir domain olan metin dosyasını okur.
    Boş satırlar ve # ile başlayan yorumlar atlanır; satır sonu
    yorumları da desteklenir ("example.com  # ana site").
    """
    domains = []
    with open(path, encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            try:
                domain = normalize_domain(line.split(" #", 1)[0])
            except ValueError as e:
                raise ValueError(f"{path}, satır {lineno}: {e}") from None
            if domain:
                domains.append(domain)
    return domains


def unique_domains(domains):
    """Tekrarları sırayı bozmadan temizler (dict anahtarları sırayı korur)."""
    return list(dict.fromkeys(d for d in domains if d))


def scan_domain(target):
    """Tek bir hedef ("host" ya da "host:port") için TLS + header taraması."""
    domain, port = split_target(target)

    # 1) TLS kontrolü
    result = check_tls(domain, port)

    # 2) HTTP header kontrolü (TLS bağlantısı başarılıysa)
    #    Header hatası TLS raporunu gizlememesi için ayrı alanda tutulur.
    if not result["errors"]:
        header_data = check_headers(domain, port)
        result["headers"]         = header_data["headers"]
        result["header_warnings"] = header_data["warnings"]
        result["final_url"]       = header_data["final_url"]
        result["http_status"]     = header_data["http_status"]
        result["header_error"]    = header_data["error"]

    # 3) Zaman damgası
    result["scan_time"] = datetime.now(timezone.utc).isoformat()
    return result


def scan_domains(domains, workers=5):
    """
    Domainleri paralel tarar; sonuçları VERİLEN SIRAYLA döndürür.

    ThreadPoolExecutor → ağ beklemesi (I/O) yoğun işlerde birden fazla
    bağlantıyı aynı anda açmamızı sağlar. executor.map sonuçları giriş
    sırasıyla verdiği için rapor her çalıştırmada aynı düzende çıkar.
    """
    workers = max(1, min(workers, len(domains)))
    with ThreadPoolExecutor(max_workers=workers) as executor:
        return list(executor.map(scan_domain, domains))


def domain_status(result):
    """Özet tablo için tek kelimelik durum: HATA / UYARI / İYİ."""
    if result["errors"]:
        return "HATA"
    days = result.get("cert_days_left")
    if (result.get("header_error") or result.get("header_warnings")
            or (days is not None and days <= 30)):
        return "UYARI"
    return "İYİ"


def build_summary(results):
    """Çoklu tarama için sayısal özet (JSON raporuna da yazılır)."""
    statuses = [domain_status(r) for r in results]
    return {
        "total": len(results),
        "ok": statuses.count("İYİ"),
        "warning": statuses.count("UYARI"),
        "error": statuses.count("HATA"),
    }


def print_summary(results):
    """Birden fazla domain tarandığında karşılaştırmalı özet tablo."""
    status_colors = {"İYİ": Colors.GREEN, "UYARI": Colors.YELLOW, "HATA": Colors.RED}
    width = max(len("Domain"), *(len(target_label(r)) for r in results))

    print(colored("=" * 60, Colors.CYAN))
    print(colored(f"  Özet — {len(results)} domain", Colors.BOLD))
    print(colored("=" * 60, Colors.CYAN))
    print(f"  {'Domain':<{width}}  {'TLS':<8} {'Gün':>5}  {'Eksik':>5}  Durum")
    for r in results:
        status = domain_status(r)
        tls = (r.get("tls_version") or "-").replace("TLSv", "")
        days = r.get("cert_days_left")
        days_txt = str(days) if days is not None else "-"
        missing = len(r.get("header_warnings") or []) if not r["errors"] else "-"
        print(f"  {target_label(r):<{width}}  {tls:<8} {days_txt:>5}  {missing!s:>5}  "
              f"{colored(status, status_colors[status])}")

    summary = build_summary(results)
    print(f"\n  {colored(str(summary['ok']) + ' iyi', Colors.GREEN)}, "
          f"{colored(str(summary['warning']) + ' uyarı', Colors.YELLOW)}, "
          f"{colored(str(summary['error']) + ' hata', Colors.RED)}")
    print()


def build_report(results):
    """
    JSON'a yazılacak rapor.
    Tek domain → v0.2 ile birebir aynı biçim (geriye dönük uyumluluk).
    Çoklu domain → özet + sonuç listesi.
    """
    if len(results) == 1:
        return results[0]
    return {
        "tool_version": __version__,
        "scan_time": datetime.now(timezone.utc).isoformat(),
        "summary": build_summary(results),
        "results": results,
    }


# ── Ana Program ──────────────────────────────────────────────────
def parse_args(argv=None):
    # argparse → komut satırı argümanlarını yöneten standart kütüphane modülü.
    parser = argparse.ArgumentParser(
        description=f"TLS Audit Tool v{__version__} — Çoklu domain TLS/HTTPS güvenlik denetimi"
    )
    parser.add_argument(
        "--domain", "-d",
        nargs="+",
        default=[],
        metavar="DOMAIN",
        help="Taranacak domain(ler); port için host:port (ör: -d example.com github.com:8443)"
    )
    parser.add_argument(
        "--file", "-f",
        type=str,
        default=None,
        help="Her satırda bir domain olan dosya (# ile yorum yazılabilir)"
    )
    parser.add_argument(
        "--workers", "-w",
        type=int,
        default=5,
        help="Aynı anda taranacak domain sayısı (varsayılan: 5)"
    )
    parser.add_argument(
        "--json", "-j",
        type=str,
        default=None,
        help="Sonuçları JSON dosyasına kaydet (ör: rapor.json)"
    )
    parser.add_argument(
        "--version", "-V",
        action="version",
        version=f"%(prog)s {__version__}"
    )

    args = parser.parse_args(argv)
    if not args.domain and not args.file:
        parser.error("en az bir --domain veya --file vermelisin")
    if args.workers < 1:
        parser.error("--workers en az 1 olmalı")
    return args


def main(argv=None):
    configure_output()
    args = parse_args(argv)

    try:
        domains = [normalize_domain(d) for d in args.domain]
        if args.file:
            domains += load_domains_from_file(args.file)
    except OSError as e:
        print(colored(f"  ✗ Domain dosyası okunamadı: {e}", Colors.RED))
        return 1
    except ValueError as e:
        print(colored(f"  ✗ Geçersiz hedef — {e}", Colors.RED))
        return 1
    domains = unique_domains(domains)
    if not domains:
        print(colored("  ✗ Taranacak geçerli domain bulunamadı", Colors.RED))
        return 1

    print(colored(f"\n  ⏳ {len(domains)} domain taranıyor: {', '.join(domains)}\n", Colors.CYAN))

    results = scan_domains(domains, workers=args.workers)

    for result in results:
        print_report(result)
    if len(results) > 1:
        print_summary(results)

    if args.json:
        save_json(build_report(results), args.json)

    return 1 if any(r["errors"] for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
