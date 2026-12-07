"""v0.3.2: doğrulama hatasında sertifika tarihlerini okuma testleri.

Çalıştırma:  python -m pytest -q
Son iki test 127.0.0.1'de gerçek bir TLS sunucusu açar (internet gerekmez);
sertifika üretmek için `cryptography` paketi yoksa atlanır.
"""

import socket
import ssl
import sys
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import tls_audit  # noqa: E402

UTC = timezone.utc


def tlv(tag, value):
    """Testler için elle DER TLV üretir (uzun biçim uzunluk dahil)."""
    n = len(value)
    if n < 0x80:
        length = bytes([n])
    else:
        raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + length + value


def handmade_cert(not_before=b"240101000000Z", not_after=b"20510615123000Z",
                  *, with_version=False, before_tag=0x17, after_tag=0x18, issuer_size=10):
    seq = lambda *parts: tlv(0x30, b"".join(parts))  # noqa: E731
    fields = []
    if with_version:
        fields.append(tlv(0xA0, tlv(0x02, b"\x02")))
    fields += [
        tlv(0x02, b"\x01\x23"),                     # serial
        seq(tlv(0x06, b"\x2a\x86\x48")),             # signature algoritması
        seq(tlv(0x0C, b"x" * issuer_size)),          # issuer
        seq(tlv(before_tag, not_before), tlv(after_tag, not_after)),
        seq(),                                       # subject (okunmaz)
    ]
    return seq(seq(*fields), seq(), tlv(0x03, b"\x00"))


def test_parse_der_validity_handmade_v1_utc_and_generalized():
    nb, na = tls_audit.parse_der_validity(handmade_cert())
    assert nb == datetime(2024, 1, 1, tzinfo=UTC)
    assert na == datetime(2051, 6, 15, 12, 30, tzinfo=UTC)


def test_parse_der_validity_skips_version_and_long_lengths():
    """[0] version alanı + 200 baytlık issuer → uzun biçim uzunluk (0x81 ..)."""
    der = handmade_cert(with_version=True, issuer_size=200)
    assert b"\x81" in der[:10] or b"\x82" in der[:10]
    assert tls_audit.parse_der_validity(der)[0].year == 2024


@pytest.mark.parametrize(("yy", "year"), [(b"49", 2049), (b"50", 1950), (b"99", 1999)])
def test_utctime_century_rule(yy, year):
    der = handmade_cert(not_before=yy + b"0101000000Z")
    assert tls_audit.parse_der_validity(der)[0].year == year


@pytest.mark.parametrize("der", [
    b"",
    b"\x30",
    b"\x30\x05\x30\x03",                      # uzunluk veriden büyük
    b"\x04\x00",                              # SEQUENCE değil
    handmade_cert()[:40],                     # yarıda kesilmiş
    handmade_cert(after_tag=0x04),            # tarih yerine OCTET STRING
    handmade_cert(not_after=b"20510615123000+0300"),  # Z yok
])
def test_parse_der_validity_rejects_garbage(der):
    with pytest.raises(ValueError):
        tls_audit.parse_der_validity(der)


def test_format_cert_time_matches_ssl_format_and_round_trips():
    dt = datetime(2026, 12, 6, 7, 8, 9, tzinfo=UTC)
    text = tls_audit.format_cert_time(dt)
    assert text == "Dec  6 07:08:09 2026 GMT"
    # check_tls'deki ayrıştırma ile aynı biçim olmalı
    assert datetime.strptime(text, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=UTC) == dt


def test_days_until_rounds_down():
    now = datetime(2026, 1, 1, tzinfo=UTC)
    assert tls_audit.days_until(now + timedelta(hours=5), now) == 0
    assert tls_audit.days_until(now - timedelta(hours=5), now) == -1
    assert tls_audit.days_until(now + timedelta(days=40, hours=1), now) == 40


def test_print_report_error_with_cert_shows_expiry(capsys):
    r = {"domain": "eski.com", "port": 443, "cert_days_left": -12,
         "certificate": {"not_after": "Nov 25 00:00:00 2026 GMT", "verified": False},
         "errors": ["Sertifika doğrulama hatası: certificate has expired"]}
    tls_audit.print_report(r)
    out = capsys.readouterr().out
    assert "certificate has expired" in out
    assert "Nov 25 00:00:00 2026 GMT" in out
    assert "SÜRESİ DOLMUŞ (12 gün önce)" in out
    assert tls_audit.domain_status(r) == "HATA"


def test_print_report_plain_error_has_no_cert_section(capsys):
    tls_audit.print_report({"domain": "yok.com", "port": 443, "errors": ["yok.com DNS çözümlenemedi"]})
    assert "Sertifika" not in capsys.readouterr().out


def test_fill_unverified_cert_stays_quiet_on_failure(monkeypatch):
    def boom(*a, **k):
        raise ConnectionResetError("koptu")
    monkeypatch.setattr(tls_audit, "fetch_unverified_cert_der", boom)
    r = {"certificate": {}, "cert_days_left": None}
    tls_audit._fill_unverified_cert(r, "x.com", 443)
    assert r == {"certificate": {}, "cert_days_left": None}


# ── Gerçek TLS sunucusu ile uçtan uca (yalnızca yerel, ağ yok) ───
def make_cert(tmp_path, not_before, not_after):
    x509 = pytest.importorskip("cryptography.x509")
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(not_before).not_valid_after(not_after)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False)
            .sign(key, hashes.SHA256()))
    cert_file, key_file = tmp_path / "c.pem", tmp_path / "k.pem"
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                           serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    return cert, cert_file, key_file


@pytest.fixture
def tls_server(tmp_path):
    """Verilen sertifikayla 127.0.0.1'de el sıkışan küçük bir TLS sunucusu."""
    servers = []

    def start(not_before, not_after):
        cert, cert_file, key_file = make_cert(tmp_path, not_before, not_after)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert_file, key_file)
        lsock = socket.create_server(("127.0.0.1", 0))
        lsock.settimeout(5)
        servers.append(lsock)

        def serve():
            for _ in range(4):  # check_tls + doğrulamasız ikinci bağlantı (+ yedek)
                try:
                    conn, _ = lsock.accept()
                except OSError:
                    return
                try:
                    with ctx.wrap_socket(conn, server_side=True):
                        pass
                except (ssl.SSLError, OSError):
                    pass  # istemci doğrulamada bağlantıyı keser — beklenen

        threading.Thread(target=serve, daemon=True).start()
        return cert, lsock.getsockname()[1]

    yield start
    for s in servers:
        s.close()


def test_check_tls_expired_cert_still_reports_expiry(tls_server):
    now = datetime.now(UTC).replace(microsecond=0)
    expiry = now - timedelta(days=12, hours=1)
    _, port = tls_server(now - timedelta(days=100), expiry)
    r = tls_audit.check_tls("localhost", port)
    # Kendinden imzalı olduğu için OpenSSL önce onu söyler; önemli olan kısa
    # verify_message'ın gelmesi (uzun "[SSL: CERTIFICATE_VERIFY_FAILED] ..." değil).
    # (OpenSSL 1.1 "self signed", 3.x "self-signed" yazar.)
    [err] = r["errors"]
    assert err.startswith("Sertifika doğrulama hatası: self")
    assert "[SSL" not in err
    assert r["cert_days_left"] == -13          # 12 gün 1 saat önce → aşağı yuvarlanır
    assert r["certificate"]["verified"] is False
    expected = tls_audit.format_cert_time(expiry)
    assert r["certificate"]["not_after"] == expected


def test_check_tls_self_signed_valid_cert_shows_days_left(tls_server):
    now = datetime.now(UTC)
    _, port = tls_server(now - timedelta(days=1), now + timedelta(days=60, hours=2))
    r = tls_audit.check_tls("localhost", port)
    assert r["errors"]                          # kendinden imzalı → yine hata
    assert r["cert_days_left"] == 60
    assert tls_audit.domain_status(r) == "HATA"
