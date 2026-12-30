# SOP: Verifikasi & Penanganan Temuan `overall_grade: T` (TLS Trust) di Aplikasi Langlang

| Atribut | Keterangan |
| --- | --- |
| **Kode Dokumen** | SOP-SEC-TLS-001 |
| **Target Contoh** | `maspandu.id` (berlaku untuk *host* lain yang dipindai Langlang) |
| **Ruang Lingkup** | Verifikasi rantai sertifikat TLS, penentuan *false positive* / *trust-store mismatch*, dan penutupan tiket |
| **Pelaksana** | Security Analyst / DevOps / Server Admin |
| **Tanggal Efektif** | 30 Desember 2026 |

---

## 1. Tujuan

Memberikan prosedur standar yang dapat diulang untuk memverifikasi temuan **`overall_grade: T`** pada aplikasi **Langlang**, membedakan apakah masalah berasal dari sertifikat server (`maspandu.id`) atau dari *trust store* / parser rantai pemindai, serta mendokumentasikan bukti sebelum menutup atau mengeskalasi temuan.

## 2. Kapan SOP Ini Dipakai

* Muncul temuan `overall_grade: T` atau teks remediasi generik terkait stack/library TLS di Langlang.
* Diperlukan bukti objektif untuk menandai temuan sebagai *false positive* / *scanner trust-store mismatch*, atau eskalasi ke tim infrastruktur/WAF.

## 3. Peran & Lingkungan Kerja

* **WSL / Terminal Klien (Linux):** menjalankan uji konektivitas, verifikasi rantai sertifikat, dan pengumpulan bukti dari sudut pandang jaringan luar.
* **Mesin / Container Scanner Langlang:** memperbarui *CA bundle* / *trust store* bila pemindai dikelola internal.
* **Terminal Server / Reverse Proxy / Panel WAF:** memeriksa *fullchain*, *renewal*, atau *override* TLS hanya jika ada bukti kegagalan di sisi server.

---

## 4. Prosedur Langkah demi Langkah

### Tahap 1 — Validasi Sertifikat & Koneksi (WSL / Terminal Klien)

1. Pastikan target ditulis sebagai *hostname* tanpa `https://`, tanpa *trailing slash*, dan tanpa `< >`.
2. Jalankan skrip pengumpulan bukti:
```bash
TARGET="maspandu.id"
OUT="/tmp/bukti-${TARGET}-tls.txt"

{
  echo "=== TLS CHECK ==="
  openssl s_client -connect "${TARGET}:443" -servername "${TARGET}" </dev/null 2>&1 \
    | grep -E "CONNECTED|s:|i:|Verify return code|depth="
  echo "=== CERT DATES ==="
  openssl s_client -connect "${TARGET}:443" -servername "${TARGET}" -showcerts </dev/null 2>/dev/null \
    | openssl x509 -noout -subject -issuer -dates
  echo "=== HTTP / TLS 1.3 ==="
  curl -sI --tlsv1.3 "https://${TARGET}" | head -n 5
} > "$OUT"
cat "$OUT"

```


3. **Kriteria lulus (indikasi *trust* sehat di OS modern):**
* `Verify return code: 0 (ok)`
* `subject=CN = <TARGET>` sesuai domain
* `notAfter` masih berlaku (belum melewati tanggal pemindaian)
* `HTTP/2 200` (atau status valid) pada TLS 1.3



### Tahap 2 — Penentuan Status Temuan

* **Tandai *False Positive / Trust-Store Mismatch*** jika Tahap 1 lulus **dan** rantai memuat hierarki/cross-sign baru (misalnya Let's Encrypt `YE1` → `Root YE` → `ISRG Root X2` / cross-sign `ISRG Root X1`) tanpa indikasi *edge* lain yang gagal.
* **Eskalasi ke Server / WAF** jika `Verify return code` bukan `0 (ok)`, sertifikat kedaluwarsa, SAN tidak cocok, atau *IP* lain mengembalikan rantai berbeda.
* **Catatan penting:** perintah `openssl`/`curl` ke target **tidak** membuktikan absennya string `overall_grade: T` di dalam Langlang. Jika perlu membuktikan tidak ada `T` di *export* laporan/API Langlang, cek langsung pada file/respons Langlang:
```bash
grep -rnE "overall_grade[\"']?\s*[:=]\s*[\"']?T\b" <file-laporan-langlang>

```


*(Kosong / exit code `1` = tidak ditemukan di file tersebut.)*

### Tahap 3 — Dokumentasi & Penutupan di Langlang

1. Cantumkan 4 baris inti di ringkasan tiket:
* `Verify return code: 0 (ok)`
* `subject` & `issuer` sertifikat
* `notAfter`
* `HTTP/2 200` (TLS 1.3)


2. Lampirkan isi `/tmp/bukti-${TARGET}-tls.txt` (atau *screenshot* / *export* JSON hasil *rescan* bila tersedia).
3. Gunakan templat catatan berikut:
> **Status:** False Positive / Trust-Store Mismatch
> **Temuan:** `overall_grade: T` pada `<TARGET>`
> **Analisis:** Sertifikat valid di trust store modern (`Verify return code: 0 (ok)`, TLS 1.3, `HTTP/2 200`). Instruksi remediasi generik stack/library TLS tidak diterapkan untuk `T` tanpa temuan protokol/cipher spesifik.
> **Tindak Lanjut:** Evaluasi pembaruan CA bundle pada scanner Langlang (jika internal) dan jadwalkan *renewal* sebelum `notAfter`.



### Tahap 4 — Tindak Lanjut Opsional & Pembersihan

* Jika ada temuan terpisah di luar `T` (misalnya *CSP* dengan `'unsafe-inline'`/`'unsafe-eval'`), catat sebagai tiket terpisah.
* Hapus berkas sementara di WSL setelah selesai dilampirkan:
```bash
rm -f /tmp/bukti-*-tls.txt

```



---

## 5. Matriks Keputusan Cepat

| Hasil Uji WSL | Tindakan |
| --- | --- |
| `Verify return code: 0 (ok)` + tanggal valid + TLS 1.3 | Tutup/tandai *false positive* di Langlang; cek CA bundle scanner |
| `18` / `20` / `21` atau `notAfter` lewat | Perbaiki *fullchain* / *renewal* di reverse proxy/server |
| *Mismatch* antar IPv4/IPv6 atau *WAF edge* | Eskalasi ke tim *edge*/WAF & *rescan* |
