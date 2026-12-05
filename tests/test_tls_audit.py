"""tls_audit.py için ağ bağlantısı gerektirmeyen birim testleri.

Çalıştırma:  python -m pytest -q
"""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import tls_audit  # noqa: E402


# ── normalize_domain ─────────────────────────────────────────────
@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("example.com", "example.com"),
        ("  Example.COM  ", "example.com"),
        ("https://example.com/", "example.com"),
        ("HTTP://example.com/login?x=1", "example.com"),
        ("", None),
        ("   ", None),
        ("# yorum satırı", None),
    ],
)
def test_normalize_domain(raw, expected):
    assert tls_audit.normalize_domain(raw) == expected


def test_unique_domains_keeps_first_order():
    assert tls_audit.unique_domains(["b.com", "a.com", "b.com", None, "c.com"]) == [
        "b.com",
        "a.com",
        "c.com",
    ]


def test_load_domains_from_file_skips_comments_and_blanks(tmp_path):
    f = tmp_path / "domains.txt"
    f.write_text(
        "# hedefler\n\nexample.com\nhttps://github.com/  # kod\n   \nGOOGLE.com\n",
        encoding="utf-8",
    )
    assert tls_audit.load_domains_from_file(f) == ["example.com", "github.com", "google.com"]


# ── Durum / özet ─────────────────────────────────────────────────
def make_result(domain, *, errors=(), warnings=(), days=200, header_error=None):
    return {
        "domain": domain,
        "tls_version": "TLSv1.3",
        "cert_days_left": days,
        "errors": list(errors),
        "header_warnings": list(warnings),
        "header_error": header_error,
    }


@pytest.mark.parametrize(
    ("kwargs", "expected"),
    [
        ({}, "İYİ"),
        ({"warnings": ["Content-Security-Policy"]}, "UYARI"),
        ({"days": 10}, "UYARI"),
        ({"header_error": "zaman aşımı"}, "UYARI"),
        ({"errors": ["DNS çözümlenemedi"]}, "HATA"),
    ],
)
def test_domain_status(kwargs, expected):
    assert tls_audit.domain_status(make_result("x.com", **kwargs)) == expected


def test_build_report_single_domain_keeps_v02_shape():
    r = make_result("a.com")
    assert tls_audit.build_report([r]) is r


def test_build_report_multi_domain_has_summary():
    results = [
        make_result("a.com"),
        make_result("b.com", warnings=["X-Frame-Options"]),
        make_result("c.com", errors=["bağlantı reddedildi"]),
    ]
    report = tls_audit.build_report(results)
    assert report["tool_version"] == tls_audit.__version__
    assert report["summary"] == {"total": 3, "ok": 1, "warning": 1, "error": 1}
    assert [r["domain"] for r in report["results"]] == ["a.com", "b.com", "c.com"]


# ── Argümanlar ve main() (ağ çağrıları sahte) ────────────────────
def test_parse_args_requires_a_source():
    with pytest.raises(SystemExit):
        tls_audit.parse_args([])


def test_parse_args_rejects_zero_workers():
    with pytest.raises(SystemExit):
        tls_audit.parse_args(["-d", "a.com", "-w", "0"])


@pytest.fixture
def fake_network(monkeypatch):
    """check_tls / check_headers yerine ağsız sahte fonksiyonlar."""
    calls = []

    def fake_check_tls(domain, port=443):
        calls.append(domain)
        result = make_result(domain)
        result.update({"port": port, "cipher_suite": "TLS_AES_256_GCM_SHA384",
                       "cipher_bits": 256, "certificate": {}, "headers": {},
                       "final_url": None, "http_status": None})
        if domain.startswith("bad"):
            result["errors"] = [f"{domain} DNS çözümlenemedi"]
        return result

    def fake_check_headers(domain, port=443):
        return {"headers": {}, "warnings": [], "final_url": f"https://{domain}/",
                "http_status": 200, "error": None}

    monkeypatch.setattr(tls_audit, "check_tls", fake_check_tls)
    monkeypatch.setattr(tls_audit, "check_headers", fake_check_headers)
    return calls


def test_main_scans_domains_and_file_in_order_without_duplicates(tmp_path, fake_network, capsys):
    f = tmp_path / "list.txt"
    f.write_text("b.com\na.com\n", encoding="utf-8")
    out = tmp_path / "rapor.json"

    code = tls_audit.main(["-d", "https://a.com/", "c.com", "-f", str(f), "-j", str(out)])

    assert code == 0
    assert sorted(fake_network) == ["a.com", "b.com", "c.com"]
    report = json.loads(out.read_text(encoding="utf-8"))
    assert [r["domain"] for r in report["results"]] == ["a.com", "c.com", "b.com"]
    assert report["summary"]["ok"] == 3
    assert "Özet — 3 domain" in capsys.readouterr().out


def test_main_returns_1_when_a_domain_fails(fake_network):
    assert tls_audit.main(["-d", "good.com", "bad.com"]) == 1


def test_main_single_domain_json_matches_v02_shape(tmp_path, fake_network):
    out = tmp_path / "tek.json"
    assert tls_audit.main(["-d", "a.com", "-j", str(out)]) == 0
    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["domain"] == "a.com"
    assert "results" not in report


def test_main_reports_missing_file(tmp_path, capsys):
    assert tls_audit.main(["-f", str(tmp_path / "yok.txt")]) == 1
    assert "okunamadı" in capsys.readouterr().out


# ── Hedef ayrıştırma: host:port, kullanıcı bilgisi, IPv6 ─────────
@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("example.com:8443", "example.com:8443"),
        ("https://Example.com:8443/panel?x=1", "example.com:8443"),
        ("example.com:443", "example.com"),
        ("https://example.com:443/", "example.com"),
        ("example.com?x=1", "example.com"),
        ("example.com#bolum", "example.com"),
        ("user@example.com", "example.com"),
        ("https://ali:parola@example.com:8443/", "example.com:8443"),
        ("[::1]:8443", "[::1]:8443"),
        ("[2001:DB8::1]", "[2001:db8::1]"),
        ("2001:db8::1", "[2001:db8::1]"),
    ],
)
def test_normalize_domain_targets(raw, expected):
    assert tls_audit.normalize_domain(raw) == expected


@pytest.mark.parametrize(
    "raw",
    ["example.com:", "example.com:0", "example.com:65536", "example.com:https",
     ":8443", "[::1", "[::1]8443", "[]:443"],
)
def test_normalize_domain_rejects_bad_targets(raw):
    with pytest.raises(ValueError):
        tls_audit.normalize_domain(raw)


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("example.com", ("example.com", 443)),
        ("example.com:8443", ("example.com", 8443)),
        ("[::1]:8443", ("::1", 8443)),
        ("[::1]", ("::1", 443)),
    ],
)
def test_split_target(target, expected):
    assert tls_audit.split_target(target) == expected


def test_scan_domain_passes_port_to_both_checks(monkeypatch):
    """Eski hata: 'example.com:8443' olduğu gibi DNS'e gidiyor → 'DNS çözümlenemedi'."""
    seen = {}

    def fake_tls(domain, port=443):
        seen["tls"] = (domain, port)
        r = make_result(domain)
        r["port"] = port
        return r

    def fake_headers(domain, port=443):
        seen["headers"] = (domain, port)
        return {"headers": {}, "warnings": [], "final_url": None,
                "http_status": 200, "error": None}

    monkeypatch.setattr(tls_audit, "check_tls", fake_tls)
    monkeypatch.setattr(tls_audit, "check_headers", fake_headers)

    result = tls_audit.scan_domain("example.com:8443")
    assert seen == {"tls": ("example.com", 8443), "headers": ("example.com", 8443)}
    assert result["domain"] == "example.com"
    assert result["port"] == 8443
    assert tls_audit.target_label(result) == "example.com:8443"


def test_check_headers_builds_url_with_port_and_ipv6(monkeypatch):
    requests = pytest.importorskip("requests")
    urls = []

    class FakeResp:
        url = "https://x/"
        status_code = 200
        headers = requests.structures.CaseInsensitiveDict()

    def fake_get(url, **kwargs):
        urls.append(url)
        return FakeResp()

    monkeypatch.setattr(requests, "get", fake_get)
    tls_audit.check_headers("example.com")
    tls_audit.check_headers("example.com", 8443)
    tls_audit.check_headers("::1", 8443)
    assert urls == ["https://example.com/", "https://example.com:8443/", "https://[::1]:8443/"]


def test_main_same_host_different_ports_are_separate_rows(tmp_path, fake_network, capsys):
    out = tmp_path / "r.json"
    assert tls_audit.main(["-d", "a.com", "a.com:443", "a.com:8443", "-j", str(out)]) == 0
    report = json.loads(out.read_text(encoding="utf-8"))
    assert [(r["domain"], r["port"]) for r in report["results"]] == [("a.com", 443), ("a.com", 8443)]
    assert "a.com:8443" in capsys.readouterr().out


def test_main_reports_bad_port_with_file_line(tmp_path, capsys):
    f = tmp_path / "list.txt"
    f.write_text("a.com\nb.com:99999\n", encoding="utf-8")
    assert tls_audit.main(["-f", str(f)]) == 1
    out = capsys.readouterr().out
    assert "satır 2" in out and "99999" in out


# ── Kalan gün = 0 ────────────────────────────────────────────────
def full_result(days):
    r = make_result("a.com", days=days)
    r.update({"port": 443, "cipher_suite": "X", "cipher_bits": 256,
              "certificate": {"not_after": "Dec  6 00:00:00 2026 GMT"}, "headers": {}})
    return r


def test_print_report_zero_days_is_not_expired(capsys):
    """timedelta.days aşağı yuvarlar: 5 saat kalan sertifika 0 gün → 'SÜRESİ DOLMUŞ' yazmamalı."""
    tls_audit.print_report(full_result(0))
    out = capsys.readouterr().out
    assert "DOLMUŞ" not in out
    assert "24 saatten az" in out


def test_print_report_negative_days_is_expired(capsys):
    tls_audit.print_report(full_result(-3))
    assert "SÜRESİ DOLMUŞ (3 gün önce)" in capsys.readouterr().out


# ── Çıktı: renk ve kodlama ───────────────────────────────────────
import io  # noqa: E402


class FakeStream(io.TextIOWrapper):
    def __init__(self, tty, encoding="cp1254"):
        super().__init__(io.BytesIO(), encoding=encoding)
        self._tty = tty

    def isatty(self):
        return self._tty


def test_configure_output_redirected_cp1254_switches_to_utf8(monkeypatch):
    """Eski hata: Windows'ta '> rapor.txt' → cp1254 → '⏳' UnicodeEncodeError."""
    s = FakeStream(tty=False)
    monkeypatch.setattr(tls_audit, "USE_COLOR", True)
    assert tls_audit.configure_output(s) is False
    s.write("⏳ ✓ ⚠ ✗ çğışöü")  # çökmemeli
    s.flush()
    assert s.buffer.getvalue().decode("utf-8") == "⏳ ✓ ⚠ ✗ çğışöü"


def test_configure_output_tty_never_crashes_and_keeps_color(monkeypatch):
    monkeypatch.setattr(tls_audit, "USE_COLOR", False)
    monkeypatch.delenv("NO_COLOR", raising=False)
    s = FakeStream(tty=True)
    assert tls_audit.configure_output(s) is True
    s.write("⏳ ok")
    s.flush()
    assert s.buffer.getvalue() == b"? ok"
    assert tls_audit.colored("x", tls_audit.Colors.RED) == "\033[91mx\033[0m"


def test_configure_output_respects_no_color(monkeypatch):
    monkeypatch.setattr(tls_audit, "USE_COLOR", True)
    monkeypatch.setenv("NO_COLOR", "1")
    assert tls_audit.configure_output(FakeStream(tty=True)) is False
    assert tls_audit.colored("x", tls_audit.Colors.RED) == "x"


def test_main_redirected_output_has_no_ansi_codes(fake_network, capsys):
    assert tls_audit.main(["-d", "a.com", "b.com"]) == 0
    assert "\033[" not in capsys.readouterr().out
