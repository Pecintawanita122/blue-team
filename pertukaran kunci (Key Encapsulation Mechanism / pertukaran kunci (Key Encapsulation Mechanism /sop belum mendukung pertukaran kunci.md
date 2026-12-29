# SOP-SEC-KEM-001: Verifikasi, Eskalasi & Penanganan `FS_KEMs: No KEMs offered`
server Anda belum mendukung pertukaran kunci (Key Encapsulation Mechanism / KEM) berbasis kriptografi pasca-kuantum (Post-Quantum Cryptography / PQC)

| Atribut | Nilai |
| --- | --- |
| **ID Dokumen** | `SOP-SEC-KEM-001` |
| **Versi** | `1.0` |
| **Tanggal Efektif** | `2026-12-29` |
| **Ruang Lingkup** | Titik terminasi TLS publik/edge (port `443`) & validasi *key exchange* TLS 1.3 |
| **Klasifikasi** | Internal Operasional / Keamanan Informasi |

---

## 1. Tujuan & Batasan

SOP ini menstandardisasi cara menguji, membedakan **keterbatasan klien penguji** vs **kondisi server/edge**, mendokumentasikan status temuan **`FS_KEMs: No KEMs offered`**, serta mengeskalasikan perubahan ke pengelola *edge* tanpa menurunkan keamanan TLS.

* **Aturan sanitasi:** Seluruh IP internal, IP publik/*edge*, nama domain, *hostname*, dan kontak tim infra wajib dipisahkan ke **Tabel Parameter** saat dokumen dibagikan atau diarsipkan.
* **Batasan teknis:** Pengujian `FS_KEMs` **tidak berlaku** pada host internal yang tidak membuka port `443` (misalnya `Connection refused` / `errno=111`). Selain itu, *client* dengan *library* lama (seperti OpenSSL `3.0.x`) **tidak dapat** membuktikan dukungan KEM modern/hybrid (seperti ML-KEM) di sisi *edge*.

---

## 2. Variabel / Parameter yang Diasingkan

Simpan nilai aktual di *vault*, tiket perubahan, atau *file* variabel lokal (jangan di-*commit* ke repositori publik):

| Variabel | Keterangan | Contoh Placeholder |
| --- | --- | --- |
| `<PRIMARY_DOMAIN>` | Domain publik yang diuji pada port `443` | `<primary-domain.tld>` |
| `<EXTRA_DOMAINS>` | Domain publik tambahan dalam ruang lingkup | `<domain-2.tld> <domain-3.tld>` |
| `<EDGE_PUBLIC_IPS>` | IP publik/edge pemegang port `443` | `<EDGE_IP_1>, <EDGE_IP_2>` |
| `<INTERNAL_HOST_IP>` | IP internal non-TLS (untuk catatan pengecualian) | `<APP_PRIVATE_IP>` |
| `<EDGE_ADMIN_CONTACT>` | Tim/PIC pengelola *reverse proxy*/WAF/CDN/ingress | `<tim-infra / edge-provider>` |
| `<SCANNER_NAME>` | Nama *scanner* & versi yang memunculkan temuan | `<scanner-name>` |
| `<CLIENT_OPENSSL_VER>` | Versi OpenSSL/*client* pada mesin penguji | `OpenSSL 3.0.13` |

---

## 3. Prasyarat & Peran

* **Pelaksana Teknis / Security:** Akses terminal Linux/WSL/macOS dengan `openssl` yang memiliki rute keluar ke `<PRIMARY_DOMAIN>:443`.
* **Admin Edge / Infrastruktur (`<EDGE_ADMIN_CONTACT>`):** Akses ke *stack* TLS pada perangkat *edge* (Nginx/Envoy/HAProxy/WAF/CDN/load balancer) dan kemampuan menjalankan *re-scan* resmi.
* **Aturan status:** Jangan menutup tiket sebagai `Closed / Remediated` hanya berdasarkan *handshake* TLS 1.3 klasik (`key share` `len=36`).

---

## 4. Prosedur Langkah demi Langkah

### Tahap A — Validasi Ruang Lingkup Target (Terminal: WSL / Mesin Penguji)

1. Pastikan target yang diuji adalah *endpoint* publik yang memang memegang port `443`.
2. Jika menguji IP internal yang mengembalikan `Connection refused` (`errno=111`), hentikan uji `FS_KEMs` pada host tersebut dan catat sebagai **Out of Scope / No TLS Listener**.

### Tahap B — Probe TLS 1.3 & Ekstensi `key share` (Terminal: WSL / Mesin Penguji)

1. Jalankan *probe* dengan menyalin **hanya** blok perintah (hindari menempelkan *output error* sebelumnya ke *prompt* Bash):
```bash
TARGET="<PRIMARY_DOMAIN>"
openssl version
openssl s_client -connect "${TARGET}:443" -servername "$TARGET" -tls1_3 -tlsextdebug </dev/null 2>&1 \
  | grep -iE "TLS server extension|key share|supported_groups|Cipher|Protocol" | head -n 30

```


2. Ulangi untuk `<EXTRA_DOMAINS>` bila termasuk ruang lingkup.
3. **Pembacaan hasil:**
* `New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384` + `key share` `len=36` → TLS 1.3 & *curve* klasik aktif, tetapi **belum membuktikan** dukungan KEM modern/hybrid.
* Output kosong / gagal konek → periksa konektivitas, SNI, atau *firewall* jalur pengujian.



### Tahap C — Evaluasi Batasan Klien vs Edge

1. Catat `<CLIENT_OPENSSL_VER>` pada mesin penguji.
2. Jika `<CLIENT_OPENSSL_VER>` belum mendukung KEM target (misalnya lini `3.0.x`), tandai bukti lokal sebagai **Inconclusive (Client Limitation)**.
3. Jika kebijakan organisasi mewajibkan bukti penutupan berbasis *scanner*, lanjutkan ke **Tahap D**.

### Tahap D — Eskalasi ke Pengelola Edge & Re-Scan

1. Kirim tiket eskalasi ke `<EDGE_ADMIN_CONTACT>` berisi:
* Nama temuan: `FS_KEMs: No KEMs offered` (dari `<SCANNER_NAME>`).
* Target publik: `<PRIMARY_DOMAIN>` / `<EDGE_PUBLIC_IPS>` (sertakan catatan bahwa host internal tidak *listen* `443`).
* Bukti *probe*: TLS 1.3 aktif, *cipher* AEAD, `key share` `len=36`, serta `<CLIENT_OPENSSL_VER>`.
* Permintaan: periksa dukungan *stack* TLS / grup KEM pada *edge* (misalnya pembaruan *library* TLS atau konfigurasi *provider* bila tersedia), lalu jalankan *re-scan* resmi.


2. **Larangan:** Jangan melakukan *downgrade* ke protokol/cipher usang (`TLSv1.0`/`TLSv1.1`, `RC4`, `3DES`) untuk memanipulasi hasil *scanner*.

### Tahap E — Penutupan atau Pencatatan Risiko

* **Jika *re-scan* tidak lagi menampilkan `FS_KEMs: No KEMs offered`:** Lampirkan laporan *re-scan* dan ubah status menjadi `Closed / Remediated`.
* **Jika *provider* *edge* belum mendukung KEM target:** Tetapkan status `Open / Unverified` atau `Risk Accepted / Deferred` sesuai persetujuan manajemen, lengkap dengan tanggal tinjauan berikutnya.

---

## 5. Matriks Bukti & Status Audit

| Kondisi | Status Tiket | Bukti Wajib Dilampirkan |
| --- | --- | --- |
| Host internal `Connection refused` (`443`) | `Not Applicable / Out of Scope` | Output `nc`/`openssl` (`errno=111`) + diagram terminasi edge |
| TLS 1.3 aktif, *client* lama (`len=36`) | `Open / Unverified (Client Limitation)` | Output `openssl version` + `s_client -tlsextdebug` |
| *Re-scan* lolos tanpa temuan | `Closed / Remediated` | Laporan *re-scan* resmi dari `<SCANNER_NAME>` |
| *Edge* belum mendukung KEM & disetujui | `Deferred / Risk Accepted` | Catatan *edge* + persetujuan manajemen |
