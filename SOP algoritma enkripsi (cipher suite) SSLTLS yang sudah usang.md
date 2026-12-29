
# Project Title

A brief description of what this project does and who it's for


## Authors

- [@octokatherine](https://www.github.com/octokatherine)


## Documentation

[Documentation](https://linktodocumentation)

# SOP-SEC-TLS-001: Remediasi & Verifikasi TLS (`cipherlist_OBSOLETED` dan `cert_chain_of_trust`) pada Nginx & Edge

| Atribut | Nilai |
| --- | --- |
| **ID Dokumen** | `SOP-SEC-TLS-001` |
| **Versi** | `1.0` |
| **Tanggal Efektif** | `2026-12-29` |
| **Ruang Lingkup** | Host aplikasi Nginx (terminasi internal/port 80) & titik terminasi TLS publik/edge (port 443) |
| **Klasifikasi** | Internal Operasional / Keamanan Informasi |

---

## 1. Tujuan & Batasan Kredensial/Data Sensitif

SOP ini menstandardisasi langkah *backup*, *hardening* TLS pada Nginx, verifikasi rantai sertifikat, serta pengumpulan bukti penutupan temuan `cipherlist_OBSOLETED: offered` dan `cert_chain_of_trust: failed (self signed)`.

* **Aturan sanitasi:** Seluruh IP internal, IP publik/edge, nama domain, jalur backup spesifik, dan *username* host wajib dipisahkan ke **Lampiran Parameter / Variabel Lingkungan** saat dokumen dibagikan lintas tim atau arsip audit.
* **Catatan arsitektur:** Apabila host aplikasi tidak membuka port `443` secara langsung (TLS diterminasi di *reverse proxy*/WAF/NAT/load balancer), pengujian `openssl` ke port `443` wajib dijalankan dari mesin/jaringan yang dapat menjangkau *endpoint* publik terkait.

---

## 2. Variabel / Parameter yang Diasingkan

Simpan nilai aktual di *vault*, tiket perubahan, atau *file* `.env` lokal (jangan di-*commit* ke repositori publik):

| Variabel | Keterangan | Contoh Placeholder |
| --- | --- | --- |
| `<APP_HOST_SSH>` | Target SSH host Nginx | `user@<app-host>` |
| `<APP_PRIVATE_IP>` | IP privat host Nginx | `<APP_PRIVATE_IP>` |
| `<EDGE_PUBLIC_IPS>` | IP publik/edge pemegang port 443 | `<EDGE_IP_1>`, `<EDGE_IP_2>` |
| `<PRIMARY_DOMAIN>` | Domain utama untuk uji TLS/rantai sertifikat | `<primary-domain.tld>` |
| `<EXTRA_DOMAINS>` | Daftar domain tambahan dalam ruang lingkup | `<domain-2.tld> <domain-3.tld>` |
| `<BACKUP_DIR>` | Direktori *backup* konfigurasi Nginx | `<BACKUP_DIR>` |
| `<REPORT_FILE>` | Nama *file* bukti hasil verifikasi host | `<REPORT_FILE>` |
| `<CA_BUNDLE_PATH>` | Path *CA bundle* sistem pada mesin penguji | `/etc/ssl/certs/ca-certificates.crt` |

---

## 3. Prasyarat & Peran

* **Pelaksana Host:** Akses `sudo` ke server Nginx (`nginx -t`, `systemctl reload nginx`, `ss`).
* **Pelaksana Verifikasi Edge:** Terminal Linux/WSL/macOS dengan `nc` dan `openssl` yang memiliki rute keluar ke `<PRIMARY_DOMAIN>:443`.
* **Rollback Plan:** Kembalikan konfigurasi dari `<BACKUP_DIR>` lalu `sudo nginx -t && sudo systemctl reload nginx` jika terjadi kegagalan sintaks atau layanan.

---

## 4. Prosedur Langkah demi Langkah

### Tahap A — Backup Konfigurasi Nginx (Terminal: SSH Host Nginx)

1. Buat salinan direktori konfigurasi sebelum perubahan:
```bash
sudo cp -a /etc/nginx "<BACKUP_DIR>"
ls -ld "<BACKUP_DIR>"

```


2. **Kriteria lolos:** Direktori `<BACKUP_DIR>` terbentuk dan berisi salinan `nginx.conf` beserta *vhost* terkait.

### Tahap B — Hardening TLS & Reload Nginx (Terminal: SSH Host Nginx)

1. Perbarui blok `SSL Settings` pada `/etc/nginx/nginx.conf` menjadi:
```nginx
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;
ssl_prefer_server_ciphers off;
ssl_session_timeout 1d;
ssl_session_cache shared:MozSSL:10m;
ssl_session_tickets off;

```


2. Periksa baris konfigurasi, validasi sintaks, *reload*, dan pastikan layanan aktif:
```bash
sudo grep -nE "ssl_protocols|ssl_ciphers|ssl_session_" /etc/nginx/nginx.conf
sudo nginx -t && sudo systemctl reload nginx
systemctl is-active nginx

```


3. **Kriteria lolos:** `nginx: configuration file test is successful` dan *output* `active`. Jika terjadi konflik zona/duplikat di `conf.d` atau `sites-enabled`, audit dengan `sudo grep -rnE "ssl_protocols|ssl_ciphers|ssl_session_" /etc/nginx/`.

### Tahap C — Perekaman Bukti Konfigurasi Host (Terminal: SSH Host Nginx)

1. Rekam *timestamp*, identitas host, status layanan, *diff* terhadap *backup*, dan *port listener*:
```bash
{
  date -u +"%Y-%m-%dT%H:%M:%SZ"
  hostname -f; hostname -I
  systemctl is-active nginx
  sudo nginx -t 2>&1
  sudo diff -u "<BACKUP_DIR>/nginx.conf" /etc/nginx/nginx.conf || true
  sudo ss -tulpn | grep -E ':80 |:443 ' || true
} | tee "<REPORT_FILE>"

```


2. **Kriteria lolos:** `<REPORT_FILE>` memuat `active`, `test is successful`, serta *diff* `-ssl_protocols` / `+ssl_protocols`. Catat secara eksplisit jika port `443` tidak *listen* di host.

### Tahap D — Uji Protokol & Cipher Edge (Terminal: Mesin Penguji / WSL / Jump Host)

1. Pastikan konektivitas TCP ke port `443`:
```bash
nc -zv -w 5 "<PRIMARY_DOMAIN>" 443

```


2. Uji seluruh versi TLS (`tls1` s.d. `tls1_3`):
```bash
TARGET="<PRIMARY_DOMAIN>"
for proto in tls1 tls1_1 tls1_2 tls1_3; do
  echo "=== $proto ==="
  timeout 5 openssl s_client -connect "${TARGET}:443" -servername "$TARGET" -$proto </dev/null 2>&1 \
    | grep -iE "Protocol|Cipher|New, TLSv|no protocols available|alert|handshake failure" | head -n 3
done

```


3. Ulangi untuk domain tambahan dalam `<EXTRA_DOMAINS>` bila masuk ruang lingkup pemindaian.
4. **Kriteria lolos (`cipherlist_OBSOLETED`):** `tls1` dan `tls1_1` gagal/ditolak (`no protocols available` atau `handshake failure`), sedangkan `tls1_2` dan/atau `tls1_3` menggunakan *cipher* AEAD (`GCM` / `CHACHA20`) tanpa `RC4`, `3DES`, `NULL`, atau `EXPORT`.

### Tahap E — Verifikasi Rantai Sertifikat Edge (Terminal: Mesin Penguji / WSL / Jump Host)

1. Ekstrak rantai sertifikat dan periksa metadata tiap berkas:
```bash
rm -f /tmp/cert_*.pem
openssl s_client -connect "<PRIMARY_DOMAIN>:443" -servername "<PRIMARY_DOMAIN>" -showcerts </dev/null 2>&1 \
  | awk '/BEGIN CERTIFICATE/,/END CERTIFICATE/{ if(/BEGIN CERTIFICATE/){a++}; out="/tmp/cert_"a".pem"; print >out}'
ls -la /tmp/cert_*.pem
for f in /tmp/cert_*.pem; do
  echo "=== $f ==="
  openssl x509 -in "$f" -noout -subject -issuer -dates
done

```


2. Verifikasi *leaf certificate* dengan menyertakan *intermediate* (`-untrusted`) dan *CA bundle*:
```bash
openssl verify \
  -CAfile "<CA_BUNDLE_PATH>" \
  -untrusted /tmp/cert_2.pem \
  -untrusted /tmp/cert_3.pem \
  /tmp/cert_1.pem

```


*(Sesuaikan jumlah berkas `-untrusted` apabila rantai yang disajikan memiliki jumlah *intermediate* berbeda.)*
3. **Kriteria lolos (`cert_chain_of_trust`):** Output menampilkan `/tmp/cert_1.pem: OK` dan masa berlaku (`notAfter`) masih aktif.

### Tahap F — Pembersihan & Penutupan Laporan

1. Hapus berkas sementara setelah bukti disalin ke tiket/laporan:
```bash
rm -f /tmp/cert_*.pem

```


2. Lampirkan ke tiket audit:
* Isi `<REPORT_FILE>` (bukti host Nginx).
* Output `openssl s_client` per domain (bukti protokol & *cipher* edge).
* Output `openssl verify` + tanggal kedaluwarsa sertifikat (bukti rantai sertifikat).
* Hasil *re-scan* resmi dari *scanner* (jika kebijakan audit mewajibkan penutupan berbasis *scanner*). Jika temuan masih muncul di *scanner*, eskalasikan *hardening* ke perangkat *edge* (`<EDGE_PUBLIC_IPS>`) dan audit eksposur berkas *backup* publik di *webroot*.



---

## 5. Matriks Bukti Cepat (Ringkasan Audit)

| Temuan | Bukti Teknis Utama | Catatan Validasi |
| --- | --- | --- |
| `cipherlist_OBSOLETED` (Host) | `<REPORT_FILE>` (`diff`, `nginx -t`, `active`) | Membuktikan konfigurasi host; bukan pengganti uji port 443 publik |
| `cipherlist_OBSOLETED` (Edge) | Loop `openssl s_client` (`tls1`–`tls1_3`) | Wajib menolak `tls1`/`tls1_1` dan memakai AEAD di `tls1_2`/`tls1_3` |
| `cert_chain_of_trust` | `openssl verify -CAfile ... -untrusted ...` | Harus menyertakan *intermediate*; verifikasi *leaf* saja dapat memicu `error 20` |