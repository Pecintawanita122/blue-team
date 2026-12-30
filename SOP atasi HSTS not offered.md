# SOP-SEC-TLS-002: Remediasi & Verifikasi `HSTS: not offered` serta Sertifikat TLS *Edge/WAF Internal* (`www` Fallback `localhost`)

| Atribut | Nilai |
| --- | --- |
| **ID Dokumen** | `SOP-SEC-TLS-002` |
| **Versi** | `1.0` |
| **Tanggal Efektif** | `2026-12-30` |
| **Ruang Lingkup** | Terminasi TLS & Header HSTS pada lapisan *edge*/WAF internal (`secure-waf`) |
| **Klasifikasi** | Internal Operasional / Keamanan Informasi |

---

## 1. Tujuan & Batasan

SOP ini menstandardisasi langkah pemeriksaan, perbaikan, dan verifikasi penutupan temuan **`HSTS: not offered`** serta kegagalan rantai sertifikat TLS (*self-signed fallback* `CN=localhost`) pada subdomain yang melewati aplikasi WAF buatan internal.

* **Aturan sanitasi:** Seluruh nama domain, IP publik/*edge*, IP internal, dan kontak pengembang WAF wajib dipisahkan ke **Tabel Parameter** saat dokumen dibagikan lintas tim atau arsip audit.
* **Batasan teknis:**
* Header HSTS dan sertifikat TLS publik **diterminasi di lapisan WAF/edge**, bukan di host aplikasi internal (port `80`).
* Jika subdomain menyajikan sertifikat *self-signed* `CN=localhost`, perbaikan utama bukan mengubah konfigurasi Nginx backend, melainkan **memperbaiki *SNI / certificate mapping*** di aplikasi WAF internal agar validasi TLS berhasil sehingga header HSTS dapat terbaca.



---

## 2. Variabel / Parameter yang Diasingkan

| Variabel | Keterangan | Contoh Placeholder |
| --- | --- | --- |
| `<APEX_DOMAIN>` | Domain utama yang sudah aktif HSTS & TLS valid | `<primary-domain.tld>` |
| `<SUBDOMAIN_FAIL>` | Subdomain yang memicu `self-signed certificate` | `www.<primary-domain.tld>` |
| `<EXTRA_DOMAINS>` | Domain lain dalam ruang lingkup audit | `<domain-2.tld>` |
| `<WAF_APP_NAME>` | Nama aplikasi WAF/reverse proxy internal | `secure-waf` |
| `<WAF_ADMIN_CONTACT>` | Tim/PIC pengembang & operator WAF internal | `<tim-dev / infra-waf>` |
| `<ALLOWED_CA>` | Certificate Authority yang dipakai di apex domain | `Let's Encrypt (ISRG Root)` |

---

## 3. Prasyarat & Peran

* **Pelaksana Teknis / Security:** Akses terminal Linux/WSL/macOS dengan `curl` dan `openssl` yang memiliki koneksi keluar ke port `443` publik.
* **Admin / Developer WAF (`<WAF_ADMIN_CONTACT>`):** Akses ke konfigurasi *reverse proxy*, *certificate store* (Certbot/ACME/Vault/Kubernetes Secret), dan *source code* SNI *mapping* pada `<WAF_APP_NAME>`.

---

## 4. Prosedur Langkah demi Langkah

### Tahap A — Pemeriksaan Awal HSTS & Sertifikat (Terminal: WSL / Mesin Penguji)

1. Uji *header* HTTP dan keberadaan `Strict-Transport-Security` pada seluruh domain dalam ruang lingkup:
```bash
for d in "<APEX_DOMAIN>" "<SUBDOMAIN_FAIL>" "<EXTRA_DOMAINS>"; do
  echo "=== $d ==="
  curl -sSI --max-time 10 "https://${d}" | grep -iE "HTTP/|server:|strict-transport-security:" || true
done

```


2. Bandingkan sertifikat TLS apex vs subdomain yang gagal:
```bash
for h in "<APEX_DOMAIN>" "<SUBDOMAIN_FAIL>"; do
  echo "=== $h ==="
  openssl s_client -showcerts -connect "${h}:443" -servername "$h" </dev/null 2>/dev/null \
    | openssl x509 -noout -subject -issuer -dates -ext subjectAltName 2>/dev/null || true
done

```


3. **Evaluasi hasil:**
* Jika `<APEX_DOMAIN>` mengembalikan `strict-transport-security` → HSTS pada apex sudah **terpenuhi** (tidak perlu diubah di backend).
* Jika `<SUBDOMAIN_FAIL>` menampilkan `subject=CN = localhost` / `issuer=CN = localhost` → Lanjut ke **Tahap B**.



### Tahap B — Eskalasi & Perbaikan di WAF Internal (`<WAF_ADMIN_CONTACT>`)

1. **Perbaiki *SNI / Virtual Host / Certificate Mapping* pada `<WAF_APP_NAME>`:**
* **Jika berbasis Nginx/OpenResty:** Pastikan blok `server_name` mencakup `<SUBDOMAIN_FAIL>` dan direktif `ssl_certificate` / `ssl_certificate_key` mengarah ke *file* sertifikat valid (bukan *default* `localhost`).
* **Jika berbasis *custom proxy* (Go/Envoy/dll.):** Periksa fungsi pemilih sertifikat berdasarkan SNI (`GetCertificate` / *SNI match*) dan pastikan `<SUBDOMAIN_FAIL>` terdaftar di *map* domain agar tidak jatuh ke *default fallback cert*.


2. **Perbarui / *Bind* Sertifikat TLS Publik:**
* Perbarui sertifikat dari `<ALLOWED_CA>` (misalnya melalui ACME/Certbot) agar **SAN memuat `<APEX_DOMAIN>` dan `<SUBDOMAIN_FAIL>`** sekaligus (atau gunakan sertifikat *wildcard* `*.<APEX_DOMAIN>`).
* Pastikan *challenge* validasi ACME (HTTP-01/DNS-01) tidak terblokir oleh aturan `<WAF_APP_NAME>`.
* **Alternatif bila `<SUBDOMAIN_FAIL>` tidak digunakan:** Konfigurasikan *redirect* `301` eksplisit ke `https://<APEX_DOMAIN>` dengan *binding* sertifikat yang valid.


3. **Pastikan Header HSTS Terkirim (Bila Belum Ada di Subdomain):**
* Terapkan header pada lapisan `<WAF_APP_NAME>` untuk respons HTTPS:
```text
Strict-Transport-Security: max-age=31536000; includeSubDomains

```


* *(Catatan: Jika seluruh subdomain belum siap HTTPS, gunakan `max-age=31536000` terlebih dahulu tanpa `includeSubDomains`.)*


4. Lakukan *reload/redeploy* layanan `<WAF_APP_NAME>` setelah perubahan.

### Tahap C — Verifikasi Pasca-Perbaikan (Terminal: WSL / Mesin Penguji)

1. Uji ulang sertifikat TLS pada `<SUBDOMAIN_FAIL>`:
```bash
openssl s_client -showcerts -connect "<SUBDOMAIN_FAIL>:443" -servername "<SUBDOMAIN_FAIL>" </dev/null 2>/dev/null \
  | openssl x509 -noout -subject -issuer -ext subjectAltName 2>/dev/null || true

```


* **Kriteria lolos:** `subject` dan `issuer` bukan lagi `localhost`, serta SAN memuat `<SUBDOMAIN_FAIL>`.


2. Uji ulang respons HTTPS dan header HSTS:
```bash
curl -sSI --max-time 10 "https://<SUBDOMAIN_FAIL>" \
  | grep -iE "HTTP/|server:|strict-transport-security:" || true

```


* **Kriteria lolos:** Tidak muncul error `curl: (60)`, status `HTTP/2` atau `HTTP/1.1` tampil normal, dan baris `strict-transport-security:` muncul di output.


3. **Rollback Plan:** Jika *reload* konfigurasi `<WAF_APP_NAME>` gagal atau mengganggu trafik `<APEX_DOMAIN>`, kembalikan *file* konfigurasi/sertifikat sebelumnya dan cek *log* error SNI sebelum mencoba kembali.

---

## 5. Matriks Bukti & Status Audit

| Kondisi | Status Tiket | Bukti Wajib Dilampirkan |
| --- | --- | --- |
| Apex & domain lain sudah ada HSTS dari `<WAF_APP_NAME>` | `Remediated / Verified` | Output `curl -sSI` menampilkan `strict-transport-security` |
| `<SUBDOMAIN_FAIL>` masih `CN=localhost` (`curl: 60`) | `Open / Blocked — WAF Cert Binding` | Output `openssl x509` (`CN=localhost`) + bukti eskalasi ke `<WAF_ADMIN_CONTACT>` |
| `<SUBDOMAIN_FAIL>` lolos TLS valid & header HSTS terbaca | `Closed / Remediated` | Output `openssl x509` + `curl -sSI` pasca-perbaikan + hasil *re-scan* |
