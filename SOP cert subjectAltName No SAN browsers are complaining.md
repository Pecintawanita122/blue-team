## Standard Operating Procedure (SOP) Validasi & Penanganan Temuan `cert_subjectAltName: No SAN, browsers are complaining`

**Nomor Dokumen:** SOP-SEC-TLS-04

**Topik:** Validasi dan Penanganan Temuan *Missing Subject Alternative Name (`cert_subjectAltName`)*

**Platform Pemindai:** `[Nama_Scanner]`

**Target Aset:** `[Domain_Target]` (`[IP_Publik_Target]`) — Port `443/tcp` (HTTPS/TLS)

**Host Terverifikasi:** `[Nama_Host_Backend]` (`[IP_Internal_Target]`)

---

### 1. Tujuan & Ruang Lingkup

SOP ini menjadi acuan standar untuk memverifikasi temuan **`cert_subjectAltName: No SAN, browsers are complaining`**, membedakan *false positive* (SAN sudah tersedia pada sertifikat *leaf* untuk domain yang diuji) dengan temuan valid (SAN kosong atau tidak mencakup *hostname*/subdomain yang diakses), serta menentukan tindakan penutupan tiket.

### 2. Prasyarat & Pemisahan Lingkungan

* **`[WSL]`:** Diperlukan untuk melakukan *handshake* TLS langsung ke port `443/tcp` dan memvalidasi respons HTTPS.
* **`[SERVER]`:** Diperlukan untuk memastikan apakah *host* terkait benar-benar menterminasi port `443/tcp` atau hanya berfungsi sebagai *backend*/*application host*.
* **Catatan:** Saran generik dari *scanner* (seperti "atur ulang stack TLS") bukan solusi langsung untuk masalah SAN; perbaikan SAN dilakukan pada penerbitan sertifikat dan konfigurasi *virtual host*/*reverse proxy*.

---

### 3. Prosedur Verifikasi

1. **Cek Atribut SAN & Respons HTTPS `[WSL]`**
```bash
# [WSL]
TARGET="[Domain_Target]"
TS=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
OUT="/tmp/bukti-san-${TS}.txt"
{
  echo "=== TIMESTAMP (UTC): $TS ==="
  echo "=== TARGET: ${TARGET}:443 ==="
  openssl s_client -connect "${TARGET}:443" -servername "$TARGET" </dev/null 2>/dev/null \
    | openssl x509 -noout -subject -issuer -dates -ext subjectAltName
  echo "=== HTTPS CHECK ==="
  curl -sI --tlsv1.3 "https://${TARGET}" | head -n 5
} > "$OUT"
cat "$OUT"

```


* **Kriteria lulus:** Muncul `X509v3 Subject Alternative Name` yang memuat `DNS:[Domain_Target]` (dan seluruh subdomain/alias yang ikut dipindai) serta status HTTP valid.


2. **Cek Terminasi TLS di Server Terkait `[SERVER]`**
```bash
# [SERVER]
ss -tulpn | grep -E ":443\b|LISTEN"
grep -rnE "ssl_certificate|listen.*443" /etc/nginx /etc/apache2 /etc/caddy 2>/dev/null || echo "NO_443_TLS_HERE"

```


* **Kriteria baca:** Jika port `443` tidak *listen* di *host* ini, terminasi TLS berada di *reverse proxy*/*load balancer*/edge di depan IP publik target.



---

### 4. Penanganan (Jika Terbukti Valid — SAN Kosong / Tidak Mencakup Target)

1. **Identifikasi Terminator TLS:** Tentukan perangkat/layanan yang memegang sertifikat publik untuk `[IP_Publik_Target]`.
2. **Terbitkan Ulang Sertifikat:** Pastikan CSR/konfigurasi CA menyertakan ekstensi SAN (`DNS:[Domain_Target]` dan subdomain terkait), bukan hanya mengandalkan `CN`.
3. **Pasang & *Reload* Layanan:** Terapkan sertifikat baru ke *reverse proxy*/web server, uji sintaks konfigurasi, lalu *reload*.
4. **Verifikasi Ulang:** Jalankan kembali langkah **3.1** dari `[WSL]` dan simpan *snapshot* baru beserta `sha256sum`.

---

### 5. Penutupan Tiket & Format Laporan (Jika False Positive)

```text
====================================================================
LAPORAN VALIDASI TEMUAN KERENTANAN — FALSE POSITIVE
====================================================================
Aplikasi Scanner : [Nama_Scanner]
Target / Domain  : [Domain_Target] ([IP_Publik_Target])
Host Terverif.   : [Nama_Host_Backend] ([IP_Internal_Target])
Port / Layanan   : 443/tcp (HTTPS / TLS)
Nama Temuan      : cert_subjectAltName: No SAN, browsers are complaining
CVE / Referensi  : N/A
Status           : False Positive
Tanggal Cek      : [YYYY-MM-DD HH:MM UTC/WIB]
File Bukti       : /tmp/bukti-san-[TIMESTAMP].txt
--------------------------------------------------------------------
KETERANGAN HASIL
Temuan dinyatakan False Positive karena klaim "No SAN" tidak sesuai
dengan atribut X.509 aktual pada [Domain_Target]:443. Hasil
pemeriksaan [WSL] menunjukkan ekstensi Subject Alternative Name
(SAN) sudah terpasang (DNS:[Domain_Target]) dengan sertifikat aktif
dan respons HTTPS normal. Pengecekan [SERVER] pada [Nama_Host_Backend]
juga memastikan tidak ada listener/terminasi TLS 443 aktif untuk
domain ini. Lakukan rescan atau tutup tiket setelah melampirkan
snapshot bukti.
====================================================================

```
