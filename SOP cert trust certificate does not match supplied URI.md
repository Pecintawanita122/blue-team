## SOP: Validasi & Penanganan Temuan `cert_trust: certificate does not match supplied URI (same w/o SNI)`

| Atribut | Keterangan |
| --- | --- |
| **Dokumen ID** | SOP-SEC-TLS-05 |
| **Versi** | 1.0 |
| **Tanggal Efektif** | 31 Desember 2026 |
| **Target Sistem** | Terminator TLS / *Reverse Proxy* (`<EDGE_IP>:443`) & *Backend Host* (`<BACKEND_HOST>`) |
| **Pemilik / Pelaksana** | System Administrator / Network & Security Engineer |
| **Status Temuan Default** | Kondisional — *Valid* untuk akses IP/non-SNI, *False Positive* untuk akses domain ber-SNI |

---

### 1. Tujuan & Ruang Lingkup

SOP ini mengatur tata cara memverifikasi dan menangani temuan **`cert_trust: certificate does not match supplied URI (same w/o SNI)`** dengan menjaga kerahasiaan identitas aset (domain, IP publik/internal, *hostname*, dan *scanner* disamarkan). Temuan ini muncul ketika sertifikat *default* pada *handshake* tanpa SNI atau akses IP langsung tidak cocok dengan URI yang diminta.

### 2. Prasyarat & Batasan Lingkungan

* **Akses `[WSL]`:** Koneksi jaringan ke `<TARGET_DOMAIN>:443` dan `<EDGE_IP>:443` untuk uji SNI vs non-SNI.
* **Akses `[SERVER]`:** Akses ke `<BACKEND_HOST>` dan perangkat/*reverse proxy* yang benar-benar memegang *listener* port `443/tcp`.
* **Catatan Saran Scanner:** Rekomendasi generik (*"atur ulang stack TLS / perbaiki pustaka"*) tidak menyasar akar masalah *default certificate* pada *virtual host*/*edge*.

---

### 3. Prosedur Verifikasi

1. **Uji Perbandingan SNI vs Tanpa SNI `[WSL]`**
```bash
# [WSL]
TARGET="<TARGET_DOMAIN>"
IP="<EDGE_IP>"

echo "=== WITH SNI ==="
openssl s_client -connect "${TARGET}:443" -servername "$TARGET" </dev/null 2>/dev/null \
  | openssl x509 -noout -subject -ext subjectAltName 2>/dev/null

echo "=== WITHOUT SNI (IP) ==="
openssl s_client -connect "${IP}:443" </dev/null 2>/dev/null \
  | openssl x509 -noout -subject -ext subjectAltName 2>/dev/null

```


* **Pembacaan hasil:**
* *SNI cocok (`CN=<TARGET_DOMAIN>`, SAN memuat `DNS:<TARGET_DOMAIN>`)* dan *non-SNI mengembalikan `CN=localhost` / sertifikat lain* → **Kondisional (Valid pada IP/non-SNI, False Positive pada domain ber-SNI)**.
* *Keduanya cocok* → **False Positive**.




2. **Cek Posisi Terminasi TLS `[SERVER]`**
```bash
# [SERVER]
ss -tulpn | grep -E ":443\b|LISTEN"
grep -rnE "ssl_certificate|listen.*443|default_server" /etc/nginx /etc/apache2 /etc/caddy 2>/dev/null || echo "NO_443_TLS_HERE"

```


* Jika port `443` tidak aktif di `<BACKEND_HOST>`, eksekusi perbaikan harus diarahkan ke *terminator* TLS/*edge* di depan `<EDGE_IP>`.



---

### 4. Cara Penanganan (Remediasi)

1. **Identifikasi Pemilik `<EDGE_IP>:443`**
Pastikan apakah terminasi TLS berada di *reverse proxy*, *load balancer*, WAF, atau *control plane* hosting.
2. **Perbaiki *Default Certificate* pada *Virtual Host* / *Edge***
* **Jika dikelola sendiri:** Ganti sertifikat *default*/*fallback* (`CN=localhost`) dengan sertifikat yang sesuai kebijakan, atau arahkan *default* HTTPS ke *handler* penolakan/halaman *fallback* yang sah tanpa mengekspos identitas internal.
* **Jika dikelola pihak ketiga / *edge*:** Ajukan perubahan *default TLS profile* atau dokumentasikan sebagai *Accepted Risk / Scope Limitation* bila akses IP langsung memang tidak didukung.


3. **Sesuaikan Cakupan Pemindaian & Tiket**
Pastikan *scanner* menguji URI berbasis nama domain dengan SNI aktif; jika akses IP langsung dilarang oleh kebijakan, catat pemisahan status pada tiket.
4. **Verifikasi Ulang**
Jalankan kembali langkah **3.1** dari `[WSL]` dan simpan *snapshot* hasil (tanpa kredensial/log sensitif) sebagai bukti penutupan.

---

### 5. Format Laporan (Identitas Disamarkan)

```text
====================================================================
LAPORAN VALIDASI TEMUAN KERENTANAN — PARTIAL / CONDITIONAL
====================================================================
Aplikasi Scanner : <SCANNER_NAME>
Target / Domain  : <TARGET_DOMAIN> (<EDGE_IP>)
Host Terverif.   : <BACKEND_HOST> (<BACKEND_IP>)
Port / Layanan   : 443/tcp (HTTPS / TLS)
Nama Temuan      : cert_trust: certificate does not match supplied URI (same w/o SNI)
CVE / Referensi  : N/A
Status           : Valid (IP/Non-SNI) / False Positive (SNI Domain)
Tanggal Cek      : <YYYY-MM-DD>
--------------------------------------------------------------------
KETERANGAN HASIL
Verifikasi [WSL] menunjukkan hasil kondisional: koneksi ber-SNI ke
<TARGET_DOMAIN>:443 menyajikan sertifikat yang sesuai dengan domain
dan SAN, sedangkan koneksi tanpa SNI ke <EDGE_IP>:443 mengembalikan
sertifikat default (mis. CN=localhost) sehingga memicu mismatch.
Host <BACKEND_HOST> tidak menterminasi TLS 443; rekomendasi bawaan
scanner tidak relevan. Penanganan difokuskan pada terminator TLS di
<EDGE_IP> (penyesuaian default vhost/sertifikat atau konfirmasi
cakupan SNI) sebelum dilakukan rescan.
====================================================================

```
