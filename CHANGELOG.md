# Değişiklik Günlüğü

## v0.3.2 — Doğrulanamayan sertifikanın bitiş tarihi

- **Önce:** Süresi dolmuş, kendinden imzalı ya da yanlış ada verilmiş bir sertifikada rapor yalnızca uzun bir OpenSSL satırı gösteriyordu (`[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: ... (_ssl.c:1018)`). Bitiş tarihi ve kalan gün kayboluyordu; özet tabloda Gün sütunu `-` idi.
- **Şimdi:** Hata kısa haliyle yazılır (`Sertifika doğrulama hatası: certificate has expired`) ve araç **doğrulamasız** ikinci bir bağlantıyla sertifikanın tarihlerini okur:

  ```
  ✗ Sertifika doğrulama hatası: self-signed certificate

  [ Sertifika (doğrulanamadı) ]
    Bitiş Tarihi   : Nov 25 17:01:17 2026 GMT
    Kalan Gün      : SÜRESİ DOLMUŞ (13 gün önce)
  ```

  JSON'da `certificate.not_before`, `certificate.not_after`, `certificate.verified: false` ve `cert_days_left` dolar. Durum yine **HATA** kalır; ikinci bağlantıda veri gönderilmez.
- **Ek paket yok:** Doğrulama kapalıyken `getpeercert()` boş döner; ham DER baytlarındaki X.509 `validity` alanı küçük bir ASN.1 okuyucusuyla (`parse_der_validity`) okunur.
- Testler 55 → 74. İkisi `127.0.0.1` üzerinde gerçek bir TLS sunucusu açar (sertifikayı `cryptography` ile üretir; paket yoksa atlanır).

## v0.3.1 — Hata düzeltmeleri

- **`host:port` desteği:** `-d example.com:8443` önceden olduğu gibi DNS'e gidip yanıltıcı "DNS çözümlenemedi" hatası veriyordu. Artık port ayrıştırılıyor; TLS ve header taraması o porta yapılıyor. `:443` yazılırsa tekrar sayılmıyor, IPv6 için `[::1]:8443`. Geçersiz port (0, 65536, `abc`) taramadan önce net bir mesajla reddediliyor; dosyada satır numarası gösteriliyor.
- **`?sorgu`, `#parça`, `kullanıcı@`** artık hedeften temizleniyor.
- **Windows'ta çıktıyı dosyaya yönlendirmek çöküyordu:** `python tls_audit.py -d x > rapor.txt` → stdout cp1254 → `⏳` için `UnicodeEncodeError`, tarama hiç başlamıyordu. Yönlendirilmiş çıktı artık UTF-8; terminalde kodlanamayan karakter `?` olur ama program çökmez.
- **Renk kodları dosyaya karışmıyor:** Terminal değilse veya `NO_COLOR` ayarlıysa ANSI renkleri kapalı.
- **Kalan gün 0:** 24 saatten az kalan (henüz geçerli) sertifika "SÜRESİ DOLMUŞ (0 gün önce)" yazıyordu; artık "24 saatten az ⚠ bugün bitiyor!".
- Testler 22 → 55.

## v0.3 — Çoklu domain desteği

```bash
# Tek domain (v0.2 ile aynı)
python3 tls_audit.py -d example.com

# Birden fazla domain — paralel taranır, sonda özet tablo çıkar
python3 tls_audit.py -d example.com github.com google.com

# Dosyadan oku (her satıra bir domain, # ile yorum) + JSON rapor
python3 tls_audit.py -f domains.example.txt -w 10 -j rapor.json
```

| Seçenek | Açıklama |
|---------|----------|
| `-d, --domain` | Bir veya daha fazla domain (`https://` ve yol kısmı otomatik temizlenir) |
| `-f, --file` | Domain listesi dosyası; boş satırlar ve `#` yorumları atlanır |
| `-w, --workers` | Aynı anda taranacak domain sayısı (varsayılan 5) |
| `-j, --json` | JSON rapor. Tek domainde v0.2 biçimi; çoklu taramada `summary` + `results` listesi |
| `-V, --version` | Sürümü gösterir |

Özet tablodaki durumlar: **İYİ** (sorun yok), **UYARI** (kritik başlık eksik, header taraması başarısız ya da sertifikanın bitmesine ≤30 gün), **HATA** (TLS bağlantısı kurulamadı). Herhangi bir domain HATA verirse program `1` çıkış koduyla biter; böylece CI veya cron içinde kullanılabilir.

Testler ağ bağlantısı gerektirmez: `pip install pytest && python -m pytest -q`.

## v0.2
- HTTP güvenlik başlıkları `requests` ile taranıyor; eksik kritik başlıklar "uyarı" olarak işaretleniyor.

## v0.1
- Tek domain için TLS versiyonu, cipher suite, sertifika ve başlık kontrolü.
