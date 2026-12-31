## SOP: Validasi & Penanganan Temuan `TLS Certificate Chain Not Trusted`

| Atribut | Keterangan |
| --- | --- |
| **Dokumen ID** | SOP-SEC-TLS-02 |
| **Versi** | 1.0 |
| **Tanggal Efektif** | 31 Desember 2026 |
| **Cakupan Target** | Endpoint HTTPS ber-SNI (`<TARGET_DOMAIN>:443` / `<EDGE_IP>`) & *Host* Internal (`<INTERNAL_HOST>` / `<INTERNAL_IP>`) |
| **Pelaksana** | Security Engineer / System Administrator |
| **Status Default** | *False Positive* pada akses domain ber-SNI bila rantai lengkap & `Verify return code: 0 (ok)` |

---

### 1. Tujuan & Ruang Lingkup

SOP ini menetapkan langkah standar untuk memverifikasi temuan **TLS Certificate Chain Not Trusted**, memastikan rantai sertifikat publik lengkap hingga *trust anchor*, memisahkan temuan ber-SNI dari akses IP langsung/tanpa SNI, serta menyusun laporan yang menyamarkan identitas aset.

### 2. Prasyarat & Batasan

* Akses jaringan keluar dari `[WSL]` untuk melakukan *handshake* TLS ke `<TARGET_DOMAIN>:443`.
* Pemahaman bahwa jika `<INTERNAL_HOST>` tidak membuka port `443`, terminasi TLS berada di lapisan *edge*/WAF/proxy di depan `<EDGE_IP>`.
* File sertifikat sementara hasil ekstraksi wajib dihapus setelah verifikasi selesai.

---

### 3. Prosedur Verifikasi (`[WSL]`)

1. **Ekstrak Rantai Sertifikat & Cek Status Verifikasi**
```bash
# [WSL]
TARGET="<TARGET_DOMAIN>"
TS=$(date -u +"%Y%m%dT%H%M%SZ")
OUT="/tmp/bukti-tls-chain-${TS}.txt"
{
  echo "=== TIMESTAMP (UTC): $TS ==="
  echo "=== VERIFY RETURN & CHAIN (SNI) ==="
  openssl s_client -showcerts -connect "${TARGET}:443" -servername "$TARGET" </dev/null 2>&1 \
    | awk '/BEGIN CERTIFICATE/,/END CERTIFICATE/{ if(/BEGIN CERTIFICATE/){n++}; print > ("/tmp/cert_"n".pem") } {print}' \
    | grep -E "s:|i:|Verify return code|depth=" || true
  echo "=== LEAF & INTERMEDIATE SUMMARY ==="
  for f in /tmp/cert_*.pem; do
    [ -f "$f" ] || continue
    echo "--- $f ---"
    openssl x509 -in "$f" -noout -subject -issuer -dates 2>/dev/null || true
  done
} | tee "$OUT"
sha256sum "$OUT"

```


* **Kriteria lulus (*False Positive*):** Muncul `Verify return code: 0 (ok)` serta urutan *subject* → *issuer* yang nyambung dari sertifikat *leaf* ke *intermediate* dan CA publik tepercaya.


2. **Pembersihan Artefak Sementara**
```bash
# [WSL]
rm -f /tmp/cert_*.pem
ls /tmp/cert_*.pem 2>/dev/null || echo "CLEAN"

```



---

### 4. Cara Penanganan (Jika Terbukti Tidak Valid / Perlu Remediasi)

1. **Identifikasi Titik Terminasi TLS:** Cek apakah port `443` aktif di `<INTERNAL_HOST>` atau di *reverse proxy*/WAF di depan `<EDGE_IP>`.
2. **Perbaiki *Fullchain* Sertifikat:** Pastikan bundle yang dipasang pada terminator TLS memuat *leaf certificate* + seluruh sertifikat *intermediate* berurutan (bukan hanya sertifikat *leaf* atau *cert* tanpa *chain*).
3. **Sinkronisasi CA / *Trust Store*:** Jika *scanner* atau klien *legacy* menolak *root* CA baru, evaluasi kebijakan kompatibilitas klien dan *cross-sign* yang didukung CA.
4. **Uji Ulang & Dokumentasi:** Jalankan ulang prosedur Bagian 3, lalu catat akses IP langsung/tanpa SNI (bila mengembalikan sertifikat *default*/*localhost*) sebagai tiket terpisah.

---

### 5. Format Laporan & Sanitasi Identitas

* **Sanitasi bukti:** Samarkan IP internal, *hostname* internal, *path* sesi admin, dan *hash* yang tidak perlu dibagikan lintas organisasi jika kebijakan mewajibkan anonimisasi.

```text
====================================================================
LAPORAN VALIDASI TEMUAN KERENTANAN — FALSE POSITIVE
====================================================================
Aplikasi Scanner : <SCANNER_NAME>
Target / Domain  : <TARGET_DOMAIN> (<EDGE_IP>)
Host Terverif.   : <INTERNAL_HOST> (<INTERNAL_IP>)
Port / Layanan   : 443/tcp (HTTPS / TLS)
Nama Temuan      : TLS Certificate Chain Not Trusted
CVE / Referensi  : N/A
Status           : False Positive
Tanggal Cek      : <YYYY-MM-DD>
--------------------------------------------------------------------
KETERANGAN HASIL
Temuan dinyatakan False Positive untuk akses domain ber-SNI
(<TARGET_DOMAIN>:443) karena hasil verifikasi openssl s_client
menampilkan rantai sertifikat lengkap dari CA publik tepercaya
dengan Verify return code: 0 (ok) serta masa berlaku sertifikat
leaf yang masih aktif. Host <INTERNAL_HOST> tidak menterminasi
TLS 443 sehingga tidak memerlukan perubahan konfigurasi pada
backend; catatan terpisah berlaku apabila pengujian memakai IP
langsung tanpa SNI atau trust store legacy (lampiran:
/tmp/bukti-tls-chain-<TS>.txt, SHA-256: <HASH_SHA256>).
====================================================================

```
