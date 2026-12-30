# SOP: Verifikasi & Penanganan Temuan `cert_chain_of_trust: failed (self signed)`

| Atribut | Keterangan |
| --- | --- |
| **Kode Dokumen** | SOP-SEC-TLS-002 |
| **Target Aset** | `<TARGET_ASSET>` (`<IP_ASSET>:443`) — tidak dicantumkan secara eksplisit |
| **Ruang Lingkup** | Validasi rantai sertifikat TLS, sanitasi bukti, penentuan *false positive* vs *true positive*, dan penutupan tiket |
| **Pelaksana** | Security Analyst / DevOps / Server Admin |
| **Tanggal Efektif** | 30 Desember 2026 |

---

## 1. Aturan Keamanan & Penyamaran (Wajib)

* **Dilarang menyebut identitas asli:** domain, *hostname*, IP publik/internal, nama server, dan *prompt* sesi SSH/WSL harus diganti menjadi `<TARGET_ASSET>`, `<IP_ASSET>`, atau `<HOST_ALIAS>` sebelum dibagikan.
* **Sanitasi kredensial & rahasia:** *header* `Authorization`, *session cookie*, *token*, *API key*, *private key*, dan sertifikat klien wajib diganti `<REDACTED>`.
* **Isolasi eksekusi:** pengecekan rantai dari sudut pandang klien dilakukan di lingkungan lokal (misalnya WSL), bukan di *host* produksi, dan file kerja sementara wajib dihapus setelah selesai.

---

## 2. Tujuan & Lingkungan Kerja

* **Tujuan:** memverifikasi apakah temuan `cert_chain_of_trust: failed (self signed)` di *scanner* merupakan *false positive* / *scanner trust-store mismatch* atau kegagalan rantai sertifikat nyata.
* **Lingkungan:**
* **Terminal Klien / WSL:** uji konektivitas, ekstraksi *raw chain*, dan pembersihan file sementara.
* **Scanner / Trust Store:** pembaruan *CA bundle* bila dikelola internal.
* **Reverse Proxy / Edge / WAF:** perbaikan *fullchain* atau *renewal* hanya jika ada bukti kegagalan nyata di jalur tersebut.



---

## 3. Prosedur Langkah demi Langkah

### Tahap 1 — Uji Konektivitas Multi-IP (Terminal Klien)

1. Masukkan domain target ke variabel lokal hanya di sesi terminal (tanpa menyimpannya ke laporan mentah):
```bash
TARGET="<TARGET_ASSET>"
for ip in $(getent ahostsv4 "$TARGET" | awk '{print $1}' | sort -u) \
          $(getent ahostsv6 "$TARGET" | awk '{print $1}' | sort -u); do
  echo "=== IP ==="
  openssl s_client -connect "${ip}:443" -servername "$TARGET" </dev/null 2>&1 \
    | grep -E "CONNECTED|s:|i:|Verify return code|verify return:" \
    | sed -E "s/${TARGET}/<TARGET_ASSET>/g; s/[0-9]+(\.[0-9]+){3}/<IP_ASSET>/g"
done

```


2. **Kriteria awal:** periksa apakah ada IP yang mengembalikan `verify return:1` dengan kode *self-signed* atau *issuer* yang berbeda dari CA publik yang diharapkan.

### Tahap 2 — Ekstraksi & Audit Raw Chain

1. Pecah sertifikat dari *handshake* TLS ke file sementara di `/tmp` lalu periksa pasangan `subject` dan `issuer`:
```bash
TARGET="<TARGET_ASSET>"
IP="<IP_ASSET>"
openssl s_client -connect "${IP}:443" -servername "$TARGET" -showcerts </dev/null 2>/dev/null \
  | awk '/BEGIN CERTIFICATE/,/END CERTIFICATE/{ if(/BEGIN CERTIFICATE/){n++}; print > ("/tmp/c"n".pem") }'
for f in /tmp/c*.pem; do
  echo "=== $f ==="
  openssl x509 -in "$f" -noout -subject -issuer \
    | sed -E "s/${TARGET}/<TARGET_ASSET>/g"
done

```


2. **Kriteria audit:** pastikan tidak ada sertifikat dengan `subject == issuer` yang tidak semestinya (kecuali *root* tepercaya yang memang diharapkan pada konteks pengujian) dan urutan rantai tersambung hingga CA yang valid.

### Tahap 3 — Penentuan Status & Dokumentasi Tiket

* **False Positive / Scanner Trust-Store Mismatch:** *raw chain* bersih, `Verify return code: 0 (ok)`, masa berlaku aktif, dan metadata *scanner* selaras dengan *endpoint* yang diuji.
* **False Positive (Unconfirmed Scanner Context):** *raw chain* bersih dari sisi klien, tetapi detail IP/*port*/egress di *scanner* tidak lengkap atau belum bisa dicocokkan penuh.
* **True Positive / Needs Escalation:** ditemukan sertifikat *self-signed* pada salah satu IP/*port*/jalur, rantai terputus, atau sertifikat kedaluwarsa.

Templat catatan tersanitasi:

```text
Status: False Positive (Unconfirmed Scanner Context)
Aset: <TARGET_ASSET> (<IP_ASSET>:443)
Temuan: cert_chain_of_trust: failed (self signed)
Bukti: Raw chain tidak memuat self-signed yang tidak diharapkan, verifikasi klien lulus, dan masa berlaku sertifikat masih aktif. Detail kredensial/identitas disamarkan (<REDACTED>).
Tindak Lanjut: Evaluasi pembaruan CA bundle/trust store pada scanner (jika internal) dan pantau renewal sertifikat sebelum jatuh tempo.

```

### Tahap 4 — Pembersihan File Sementara (Wajib)

1. Tinjau dulu daftar file agar yakin hanya file kerja yang terhapus:
```bash
ls -la /tmp/c*.pem

```


2. Hapus file sementara (tanpa `-r` dan pastikan *prompt* berada di lingkungan klien yang dimaksud):
```bash
rm -f /tmp/c*.pem

```



---

## 4. Matriks Keputusan Cepat

| Temuan Teknis | Status Tiket | Tindakan Utama |
| --- | --- | --- |
| Rantai valid & *Verify return code: 0 (ok)* | *False Positive* / *Trust-Store Mismatch* | Lampirkan bukti tersanitasi; cek *CA bundle* *scanner* |
| Rantai valid, metadata *scanner* kosong | *False Positive (Unconfirmed Context)* | Catat batas verifikasi; hindari klaim mutlak |
| Ada *self-signed* / *expired* / *mismatch* | *True Positive* | Eskalasi ke tim *edge*/WAF/*reverse proxy* untuk *reissue/reload* |
