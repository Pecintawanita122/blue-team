## SOP: Validasi & Penanganan Temuan `BREACH` (HTTP Compression Side-Channel)

| Atribut | Keterangan |
| --- | --- |
| **Dokumen ID** | SOP-SEC-HTTP-03 |
| **Versi** | 1.0 |
| **Tanggal Efektif** | 31 Desember 2026 |
| **Cakupan Target** | Endpoint HTTPS (`<TARGET_DOMAIN>:443` / `<EDGE_IP>`) & *Host* Internal (`<INTERNAL_HOST>` / `<INTERNAL_IP>`) |
| **Pelaksana** | Security Engineer / Application & Edge Administrator |
| **Status Default** | *False Positive* (pada cakupan `'/'` tanpa *secret* terefleksi & transport TLS modern) atau *Needs Context Verification* |

---

### 1. Tujuan & Ruang Lingkup

SOP ini menetapkan prosedur standar untuk memvalidasi temuan deteksi kompresi HTTP (`br`/`gzip`/`deflate`) yang dikaitkan dengan **BREACH**, memisahkan *side-channel* kompresi dari isu *stack* TLS, menentukan langkah penanganan yang tidak merusak performa secara membabi buta, serta menyusun laporan dengan identitas aset yang disamarkan.

### 2. Prasyarat & Batasan

* Akses jaringan keluar dari `[WSL]` untuk memeriksa *response headers* dan negosiasi TLS ke `<TARGET_DOMAIN>:443`.
* Pemahaman bahwa BREACH memerlukan kombinasi: (a) kompresi aktif pada respons, (b) rahasia sensitif (token CSRF, *session secret*, data privat) yang terefleksi di *body*, dan (c) kemampuan penyerang memicu permintaan berulang lintas *origin*.
* Jika `<INTERNAL_HOST>` tidak menterminasi port `443`, pengaturan kompresi dan *header* berada di lapisan *edge*/WAF/*reverse proxy* di depan `<EDGE_IP>`.

---

### 3. Prosedur Verifikasi (`[WSL]`)

1. **Cek Header Kompresi, Cache, & Protokol TLS**
```bash
# [WSL]
TARGET="<TARGET_DOMAIN>"
IP="<EDGE_IP>"
TS=$(date -u +"%Y%m%dT%H%M%SZ")
OUT="/tmp/bukti-breach-${TS}.txt"
{
  echo "=== TIMESTAMP (UTC): $TS ==="
  echo "=== COMPRESSION HEADERS (br / gzip / deflate) ==="
  curl -sI --max-time 10 --resolve "${TARGET}:443:${IP}" \
    -H "Accept-Encoding: br, gzip, deflate" "https://${TARGET}/" \
    | grep -iE "^(HTTP/|content-encoding|vary|cache-control|server:|x-)" || true
  echo "=== TLS PROTOCOL / CIPHER CHECK ==="
  openssl s_client -connect "${IP}:443" -servername "$TARGET" </dev/null 2>&1 \
    | grep -E "Protocol|Cipher|New, TLSv" | head -n 5 || true
} | tee "$OUT"
sha256sum "$OUT"

```


* **Kriteria baca:** Catat `content-encoding`, `cache-control`, `vary`, serta versi TLS/cipher. Adanya `br`/`gzip` bukan berarti bug TLS.


2. **Tinjau Cakupan *Endpoint* Sensitif**
* Pastikan *endpoint* yang mengembalikan data terautentikasi, token CSRF, atau *secret* tidak mencampur rahasia statis/terprediksi dengan kompresi lintas *origin*.



---

### 4. Cara Penanganan (Remediasi & Mitigasi)

1. **Hindari Menonaktifkan Kompresi Secara Global Tanpa Evaluasi:** Mematikan `br`/`gzip` di seluruh situs berdampak pada latensi dan *bandwidth*; gunakan sebagai opsi terakhir bila kebijakan kepatuhan mewajibkan.
2. **Lindungi Lapisan Aplikasi / Auth:**
* Terapkan atribut `SameSite` yang tepat pada *cookie* sesi dan hindari refleksi token statis di *body* HTML terkompresi.
* Gunakan *token* per-permintaan / *masking* (seperti pola XOR/randomisasi token CSRF) bila relevan.
* Pisahkan respons privat/sensitif dengan `Cache-Control: no-store` atau *header* keamanan tambahan sesuai kebutuhan aplikasi.


3. **Koordinasi Edge / WAF:** Jika perubahan kompresi atau aturan *bypass* diperlukan, terapkan pada terminator TLS di depan `<EDGE_IP>`, bukan pada `<INTERNAL_HOST>` yang tidak membuka port `443`.
4. **Uji Ulang & Catat Risiko:** Lakukan verifikasi ulang setelah perubahan dan dokumentasikan *scope* pengujian (`'/'` vs *authenticated routes*).

---

### 5. Format Laporan & Sanitasi Identitas

* **Sanitasi bukti:** Samarkan *hostname* internal, IP internal, IP sumber admin, *path* lokal sensitif, serta *hash* bila dibagikan ke pihak eksternal yang tidak berhak.

```text
====================================================================
LAPORAN VALIDASI TEMUAN KERENTANAN — FALSE POSITIVE
====================================================================
Aplikasi Scanner : <SCANNER_NAME>
Target / Domain  : <TARGET_DOMAIN> (<EDGE_IP>)
Host Terverif.   : <INTERNAL_HOST> (<INTERNAL_IP>)
Port / Layanan   : 443/tcp (HTTPS)
Nama Temuan      : BREACH: potentially VULNERABLE, br gzip HTTP compression detected (only supplied '/' tested)
CVE / Referensi  : BREACH (CVE-2013-3587 / HTTP Compression Side-Channel)
Status           : False Positive
Tanggal Cek      : <YYYY-MM-DD>
--------------------------------------------------------------------
KETERANGAN HASIL
Temuan ditandai False Positive pada cakupan pengujian terbatas
('/') karena verifikasi [WSL] menunjukkan koneksi menggunakan
protokol/cipher TLS modern melalui edge (<EDGE_SERVER>) dengan
header cache-control dan keamanan yang tercatat, sementara kompresi
yang terdeteksi bukan kelemahan stack TLS. Host <INTERNAL_HOST>
tidak menterminasi TLS 443 sehingga tidak memerlukan perubahan di
backend; evaluasi lanjutan hanya diperlukan apabila terdapat route
sensitif/terautentikasi yang merefleksikan secret atau token CSRF
dalam respons terkompresi (lampiran: /tmp/bukti-breach-<TS>.txt,
SHA-256: <HASH_SHA256>).
====================================================================

```
