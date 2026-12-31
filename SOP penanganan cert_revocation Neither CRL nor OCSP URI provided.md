## Standard Operating Procedure (SOP) Penanganan Temuan `cert_revocation: Neither CRL nor OCSP URI provided`

**Nomor Dokumen:** SOP-SEC-TLS-03

**Topik:** Validasi dan Penanganan Temuan *Certificate Revocation URI Missing (`cert_revocation`)*

**Platform Pemindai:** `[Nama_Aplikasi_Scanner]` (contoh: Langlang)

**Target Aset:** `[Domain_Target]` / `[IP_Publik_Target]` (Port TLS/HTTPS, mis. `maspandu.id:443`)

---

### 1. Tujuan & Ruang Lingkup

SOP ini mengatur tata cara memverifikasi temuan **tidak adanya URI CRL maupun OCSP** pada sertifikat TLS/X.509, membedakan **false positive** (ketika CRL/OCSP URI sebenarnya ada atau CA modern memang tidak memakai OCSP responder klasik) dengan **temuan valid** (sertifikat internal/privat tanpa mekanisme pencabutan), serta menentukan status penutupan tiket yang tepat.

### 2. Prasyarat & Batasan Tanggung Jawab

* **Akses pengujian:** Terminal eksternal (`[WSL / Laptop]`) untuk *handshake* TLS publik dan akses SSH (`[SERVER]`) ke *host* terkait.
* **Pemisahan lapisan:** Temuan ini hanya menilai atribut rantai sertifikat di terminator TLS aktif; pengecekan di *backend host* yang tidak menterminasi port `443` hanya berfungsi sebagai bukti negatif/non-terminasi.
* **Hindari perubahan prematur:** Jangan mengganti CA publik hanya karena *scanner* menuntut OCSP URI klasik jika rantai sertifikat sudah memiliki CRL atau menggunakan profil CA modern berumur pendek.

---

### 3. Prosedur Verifikasi (Validasi Temuan)

1. **Ekstraksi Rantai Sertifikat & Cek OCSP Stapling `[WSL / Laptop]`**
Ambil seluruh sertifikat dalam rantai (`leaf`, *intermediate*, *root*) dan periksa baris **Authority Information Access (AIA)**, **CRL Distribution Points**, serta status *stapling*:
```bash
# [WSL]
TARGET="[Domain_Target]"
openssl s_client -connect "${TARGET}:443" -servername "$TARGET" -showcerts </dev/null 2>/dev/null \
  | awk '/BEGIN CERTIFICATE/,/END CERTIFICATE/{ if(/BEGIN CERTIFICATE/){a++}; out="/tmp/cert_"a".pem"; print >out }'

for f in /tmp/cert_*.pem; do
  [ -f "$f" ] || continue
  echo "=== $f ==="
  openssl x509 -in "$f" -noout -subject -issuer -dates
  openssl x509 -in "$f" -noout -text | grep -E "CA Issuers - URI|OCSP - URI|CRL Distribution Points|URI:http" || echo "NO_URI"
done

echo "=== OCSP STAPLE CHECK ==="
openssl s_client -connect "${TARGET}:443" -servername "$TARGET" -status </dev/null 2>&1 \
  | grep -i -E "OCSP Response|Cert Status|Responder" || true
rm -f /tmp/cert_*.pem

```


2. **Cek Direktif TLS / Stapling di Server Terkait `[SERVER]`**
Pastikan apakah server yang diperiksa memang menterminasi TLS atau hanya *backend* non-443:
```bash
# [SERVER]
ss -tulpn | grep LISTEN
grep -rnE "ssl_stapling|ssl_stapling_verify|ssl_trusted_certificate|SSLCertificateFile|ssl_certificate" \
  /etc/nginx /etc/apache2 /etc/caddy 2>/dev/null || echo "NO_TLS_DIRECTIVES_FOUND"

```


3. **Klasifikasi Hasil**
* **False Positive:** Ekstensi **CRL Distribution Points** (`URI:http://...`) atau OCSP URI **ada** pada sertifikat *leaf*/*chain* (meski tidak ada baris `OCSP - URI` terpisah). Lanjut ke **Bagian 5A**.
* **Informational / Accepted Risk:** Sertifikat publik dari CA modern/ACME valid dan berumur pendek, **tidak** punya URI CRL/OCSP, dan tidak ada kewajiban kebijakan internal untuk memaksa OCSP *responder*. Lanjut ke **Bagian 5B**.
* **Valid / Perlu Remediasi:** Sertifikat internal/*self-signed*/*private CA* tanpa mekanisme pencabutan yang dapat dijangkau, atau kebijakan kepatuhan mewajibkan CRL/OCSP aktif. Lanjut ke **Bagian 4**.



---

### 4. Cara Penanganan (Remediasi — Khusus Klasifikasi Valid)

1. **Penerbitan Ulang Sertifikat (Internal / Private CA)**
Terbitkan ulang sertifikat dari CA internal dengan menyertakan ekstensi **CRL Distribution Points** dan/atau **OCSP AIA URI** yang dapat diakses klien di jaringan tujuan.
2. **Konfigurasi Stapling (Jika Didukung Stack & CA)**
Pada *reverse proxy*/terminator TLS yang mendukung (misalnya Nginx/Apache/Envoy), pastikan *full chain* valid lalu aktifkan *OCSP stapling* dan *verify* sesuai dokumentasi versi *daemon* yang dipakai.
3. **Verifikasi Ulang**
Ulangi langkah **3.1** dari `[WSL]` untuk memastikan ekstensi dan respons *handshake* sesuai, lalu simpan *snapshot* berstempel waktu UTC.

---

### 5. Penutupan Tiket & Dokumentasi

* **5A. Template False Positive (contoh kasus CRL tersedia):**
> **Status:** False Positive
> **Keterangan Hasil:** Output `openssl s_client` & `x509` pada `[Domain_Target]:443` menunjukkan **CRL Distribution Points** tersedia pada sertifikat *leaf* (`[URI_CRL]`) maupun rantai di bawahnya, sehingga klaim *"Neither CRL nor OCSP URI provided"* tidak sesuai fakta. Ketiadaan `OCSP response` saat *handshake* (`no response sent`) bukan bukti kerentanan; host `[Host_Backend]` juga tidak menterminasi port `443`. Mohon *rescan* atau tutup tiket.


* **5B. Template Informational / Accepted Risk:**
> **Status:** Informational / Accepted Risk
> **Keterangan Hasil:** Sertifikat `[Domain_Target]:443` valid dan menggunakan masa berlaku pendek dari CA tepercaya; tidak ada URI CRL/OCSP klasik pada atribut X.509, namun risiko dinilai rendah dan diterima sesuai kebijakan TLS organisasi.


* **Arsip Bukti:** Simpan *output* mentah blok `cert_1.pem` s.d. `OCSP STAPLE CHECK` beserta `sha256sum` file `.txt` sebagai lampiran audit.
