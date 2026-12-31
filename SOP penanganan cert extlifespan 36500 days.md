## Standard Operating Procedure (SOP) Penanganan Temuan `cert_extlifeSpan: 36500 days` (Anomali Masa Berlaku Sertifikat TLS)

**Nomor Dokumen:** SOP-SEC-TLS-02

**Topik:** Validasi dan Penanganan Temuan *Extended Certificate Lifespan (`cert_extlifeSpan: 36500 days`)*

**Platform Pemindai:** `[Nama_Aplikasi_Scanner]`

**Target Aset:** `[Domain_Target]` / `[IP_Address_Target]` (Port TLS/HTTPS)

---

### 1. Tujuan & Ruang Lingkup

SOP ini menjadi panduan standar untuk memvalidasi temuan sertifikat TLS/X.509 dengan masa berlaku ekstrem (~100 tahun / `36500 days`) yang dilaporkan oleh `[Nama_Aplikasi_Scanner]`, membedakan antara temuan valid (*self-signed*/*internal CA* berumur panjang) dengan *false positive*/*stale scan data* (termasuk jika judul temuan pada scanner mengalami *metadata mismatch*), serta mengeksekusi langkah penanganan yang aman.

### 2. Prasyarat & Pencegahan Risiko

* Pastikan memiliki akses ke jaringan pengujian eksternal (`[WSL / Laptop]`) dan akses administrator (`sudo`/`root`) pada server target (`[SERVER]`).
* **Peringatan Layanan Internal:** Sebelum mengganti sertifikat berumur panjang pada layanan internal (VPN, agen monitoring, *cluster*), pastikan *client* tidak menggunakan *certificate pinning* agar koneksi manajemen tidak terputus.
* Simpan cadangan (*backup*) konfigurasi *web server*/*reverse proxy* sebelum melakukan perubahan atau *reload* layanan.

---

### 3. Prosedur Verifikasi (Validasi Temuan)

1. **Resolusi DNS & Cek Sertifikat Publik `[WSL / Laptop]`**
Pastikan alamat IP tujuan dan periksa masa berlaku sertifikat pada port HTTPS standar serta port TLS alternatif:
```bash
# [WSL]
TARGET="[Domain_Target]"
getent ahosts "$TARGET"

for p in 443 8443 9443 2083 2087 636; do
  echo "=== $TARGET:$p ==="
  timeout 4 openssl s_client -connect "${TARGET}:${p}" -servername "$TARGET" </dev/null 2>/dev/null \
    | openssl x509 -noout -subject -issuer -dates 2>/dev/null
done

```


*Catat nilai `notBefore` dan `notAfter` yang muncul pada setiap port aktif.*
2. **Pengecekan Port Aktif & File Sertifikat Lokal `[SERVER]`**
Periksa layanan yang *listen*, konfigurasi *web server*/*proxy*, dan cari file sertifikat dengan tahun kedaluwarsa ekstrem (`2080–2199`):
```bash
# [SERVER]
ss -tulpn | grep LISTEN
grep -rnE "ssl_certificate|SSLCertificateFile|tls " /etc/nginx /etc/apache2 /etc/caddy 2>/dev/null
grep -rn "snakeoil" /etc/nginx/sites-enabled/ /etc/nginx/conf.d/ 2>/dev/null || echo "NO_ACTIVE_SNAKEOIL"

find /etc /opt /var/lib/docker /etc/ssl -type f \( -name "*.pem" -o -name "*.crt" -o -name "*.cer" -o -name "*.der" \) 2>/dev/null \
  | xargs -r -I{} sh -c 'end=$(openssl x509 -in "{}" -noout -enddate 2>/dev/null | cut -d= -f2); [ -n "$end" ] && echo "$end  {}"' \
  | grep -E "20[89][0-9]|21[0-9]{2}" || echo "NO_EXTREME_CERTS"

```


3. **Evaluasi Hasil**
* **Kategori A (Temuan Valid):** Ditemukan port atau file sertifikat dengan masa berlaku ekstrem (~100 tahun / `notAfter` jauh di masa depan). Lanjutkan ke **Bagian 4 (Langkah Penanganan)**.
* **Kategori B (Tidak Terbukti / *False Positive* / *Stale Data*):** Sertifikat publik menggunakan CA resmi dengan masa berlaku normal (misalnya 90 hari – 1 tahun), port alternatif tidak merespons TLS, dan server mengembalikan `NO_EXTREME_CERTS`. Langsung menuju **Bagian 5 (Penutupan & Dokumentasi)**.



---

### 4. Langkah Penanganan (Remediasi)

*(Hanya dilakukan jika hasil evaluasi masuk **Kategori A**.)*

1. **Identifikasi Pemilik Layanan**
Tentukan apakah sertifikat tersebut digunakan oleh *reverse proxy* publik (Nginx/Apache), panel manajemen, *container* Docker, atau layanan internal.
2. **Rotasi & Penggantian Sertifikat**
* **Untuk layanan publik:** Ganti sertifikat dengan sertifikat dari CA tepercaya (misalnya Let's Encrypt / CA komersial) dengan masa berlaku standar dan aktifkan pembaruan otomatis (*auto-renewal* via Certbot/ACME).
* **Untuk layanan internal:** Terbitkan ulang sertifikat menggunakan Internal CA organisasi dengan masa berlaku wajar (maksimal 1 tahun / 397 hari).


3. **Perketat Konfigurasi Stack TLS**
Pastikan hanya protokol modern (**TLS 1.2** dan **TLS 1.3**) yang aktif dan nonaktifkan protokol usang (SSLv3, TLS 1.0, TLS 1.1) serta *cipher suite* lemah pada konfigurasi layanan terkait.
4. **Validasi & *Reload* Layanan**
```bash
# [SERVER] - contoh untuk Nginx
sudo nginx -t && sudo systemctl reload nginx

```


5. **Verifikasi Ulang dari Eksternal `[WSL / Laptop]`**
Jalankan kembali perintah `openssl s_client` pada port yang diperbaiki untuk memastikan `notBefore` dan `notAfter` sudah berada dalam rentang normal.

---

### 5. Penutupan Tiket & Dokumentasi di `[Nama_Aplikasi_Scanner]`

1. Lakukan pemindaian ulang (*rescan*) pada `[Domain_Target]` / `[IP_Address_Target]`.
2. Jika temuan masih muncul akibat data lama (*stale data*) atau anomali *metadata* pada scanner, lampirkan *snapshot* bukti berstempel waktu (*timestamp* UTC) yang memuat:
* Resolusi DNS (`getent ahosts`) dan masa berlaku sertifikat aktual port `443`.
* Hasil pemindaian port TLS alternatif.
* Output `NO_ACTIVE_SNAKEOIL` dan `NO_EXTREME_CERTS` dari `[SERVER]`.


3. **Template Catatan Penutupan:**
> **Status:** False Positive / Unconfirmed (Perlu Rescan) *(atau Mitigated jika masuk Kategori A)*
> **Aset:** `[Domain_Target]` (`[IP_Address_Target]`)
> **Verifikasi:** Pengecekan langsung pada `[Timestamp_UTC]` menunjukkan sertifikat publik pada port `443` diterbitkan oleh `[Issuer_CA]` dengan masa berlaku normal (`[notBefore]` s.d. `[notAfter]`). Port TLS alternatif tidak menyajikan sertifikat berumur panjang, dan pengecekan lokal di server menghasilkan `NO_ACTIVE_SNAKEOIL` serta `NO_EXTREME_CERTS`. Mohon konfirmasi IP/port spesifik yang memicu `cert_extlifeSpan: 36500 days` atau lakukan *rescan* untuk penutupan tiket.
