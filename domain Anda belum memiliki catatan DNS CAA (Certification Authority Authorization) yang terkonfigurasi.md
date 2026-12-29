# SOP-SEC-DNS-001: Remediasi, Eskalasi & Verifikasi `DNS_CAArecord`

| Atribut | Nilai |
| --- | --- |
| **ID Dokumen** | `SOP-SEC-DNS-001` |
| **Versi** | `1.0` |
| **Tanggal Efektif** | `2026-12-29` |
| **Ruang Lingkup** | Pengelolaan record DNS otoritatif (CAA) untuk domain publik |
| **Klasifikasi** | Internal Operasional / Keamanan Informasi |

---

## 1. Tujuan & Batasan

SOP ini menstandardisasi langkah pemeriksaan, pengajuan perubahan (eskalasi), dan verifikasi penutupan temuan **`DNS_CAArecord`** (ketiadaan *Certification Authority Authorization* record pada zona DNS).

* **Aturan sanitasi:** Seluruh nama domain, *nameserver* spesifik, alamat IP, dan kontak admin DNS wajib dipisahkan ke **Tabel Parameter** saat dokumen dibagikan lintas tim atau arsip audit.
* **Batasan teknis:** `DNS_CAArecord` **bukan** kerentanan konfigurasi Nginx/TLS di host server dan **tidak berlaku** pada alamat IP privat maupun publik. Perubahan hanya dapat dilakukan di **panel DNS otoritatif** oleh pemilik akun atau administrator DNS.

---

## 2. Variabel / Parameter yang Diasingkan

Simpan nilai aktual di *vault*, tiket perubahan, atau dokumen internal terpisah:

| Variabel | Keterangan | Contoh Placeholder |
| --- | --- | --- |
| `<PRIMARY_DOMAIN>` | Domain publik yang diuji | `<primary-domain.tld>` |
| `<EXTRA_DOMAINS>` | Domain tambahan dalam ruang lingkup (bila ada) | `<domain-2.tld> <domain-3.tld>` |
| `<DNS_PROVIDER>` | Penyedia/panel DNS otoritatif | `<nama-provider-dns>` |
| `<AUTH_NS>` | *Nameserver* otoritatif aktif | `<ns1.provider.tld>, <ns2.provider.tld>` |
| `<ALLOWED_CA>` | Certificate Authority yang aktif menerbitkan sertifikat | `letsencrypt.org` |
| `<IODEF_EMAIL>` | Email penerima laporan pelanggaran CAA (opsional) | `security@<primary-domain.tld>` |
| `<DNS_ADMIN_CONTACT>` | Tim/PIC pemilik akses panel DNS | `<tim-infra / registrar>` |

---

## 3. Prasyarat & Peran

* **Pelaksana Teknis / Security:** Akses terminal Linux/WSL/macOS dengan `curl` (atau `dig`/`host`/`nslookup` jika tersedia) untuk verifikasi DNS publik via *DNS over HTTPS* (DoH).
* **Admin DNS (`<DNS_ADMIN_CONTACT>`):** Akses login ke `<DNS_PROVIDER>` dengan hak mengubah zona DNS `<PRIMARY_DOMAIN>`.
* **Catatan:** Apabila pelaksana teknis tidak memiliki akses ke `<DNS_PROVIDER>`, alur langsung masuk ke **Tahap B (Eskalasi)** dan status tiket ditandai *Open / Blocked — Pending DNS Admin Access*.

---

## 4. Prosedur Langkah demi Langkah

### Tahap A — Pemeriksaan Awal Record CAA (Terminal: Mesin Penguji / WSL)

1. Uji keberadaan *record* CAA (`type=257`) pada `<PRIMARY_DOMAIN>` dan zona induknya:
```bash
DOMAIN="<PRIMARY_DOMAIN>"
curl -sG "https://dns.google/resolve" --data-urlencode "name=${DOMAIN}" --data-urlencode "type=CAA" | head -c 800; echo

PARENT="${DOMAIN#*.}"
curl -sG "https://dns.google/resolve" --data-urlencode "name=${PARENT}" --data-urlencode "type=CAA" | head -c 800; echo

```


*(Jika `dig` tersedia, dapat menggunakan `dig +short CAA "<PRIMARY_DOMAIN>"`.)*
2. Catat *nameserver* otoritatif dari field `"Authority"` (SOA) jika `"Answer"` kosong.
3. **Evaluasi hasil:**
* Jika muncul array `"Answer"` dengan `"type":257` → Lanjut ke **Tahap D (Penutupan)**.
* Jika `"Answer"` kosong (hanya muncul `"Authority"` / SOA) → Lanjut ke **Tahap B**.



### Tahap B — Pengajuan / Eskalasi ke Admin DNS (Jika Tidak Punya Akses Panel)

1. Kirim tiket atau permintaan perubahan kepada `<DNS_ADMIN_CONTACT>` dengan rincian:
* **Domain target:** `<PRIMARY_DOMAIN>` (dikelola di `<DNS_PROVIDER>` / `<AUTH_NS>`).
* **Perubahan yang diminta:** Tambahkan record `CAA` pada host `@` (lihat **Tahap C**).
* **Bukti kondisi awal:** Salinan *output* DoH dari **Tahap A** (`Status: 0`, tanpa `"Answer"`).
* **Referensi keamanan:** Sertakan `<ALLOWED_CA>` yang saat ini digunakan pada sertifikat aktif agar proses *auto-renewal* tidak terganggu.


2. Perbarui status tiket sementara menjadi: **`Open / Pending DNS Change`** (atau *Risk Accepted* apabila `<DNS_PROVIDER>` tidak mendukung tipe record `CAA` dan telah disetujui manajemen).

### Tahap C — Penambahan Record CAA (Pelaksana: `<DNS_ADMIN_CONTACT>` di `<DNS_PROVIDER>`)

1. Masuk ke menu **DNS Zone Editor** untuk `<PRIMARY_DOMAIN>`.
2. Tambahkan record berikut (sesuaikan bila ada lebih dari satu CA aktif):
* **Name / Host:** `@`
* **Type:** `CAA`
* **Value / Data (Wajib):** `0 issue "<ALLOWED_CA>"`
* **Value / Data (Opsional — wildcard):** `0 issuewild "<ALLOWED_CA>"` *(atau `0 issuewild ";"` jika ingin melarang wildcard)*
* **Value / Data (Opsional — pelaporan):** `0 iodef "mailto:<IODEF_EMAIL>"`


3. Simpan perubahan dan tunggu propagasi sesuai TTL zona (umumnya 10 menit / 600 detik atau lebih bergantung *cache resolver*).

### Tahap D — Verifikasi Pasca-Perubahan (Terminal: Mesin Penguji / WSL)

1. Jalankan kembali kueri DoH untuk `<PRIMARY_DOMAIN>` (dan `<EXTRA_DOMAINS>` bila termasuk ruang lingkup):
```bash
DOMAIN="<PRIMARY_DOMAIN>"
curl -sG "https://dns.google/resolve" --data-urlencode "name=${DOMAIN}" --data-urlencode "type=CAA" | head -c 800; echo

```


2. **Kriteria lolos:** Muncul array `"Answer"` dengan `"type":257` dan nilai `"data"` memuat `<ALLOWED_CA>` yang diminta.
3. **Rollback Plan:** Jika terjadi kegagalan penerbitan/perpanjangan sertifikat, hapus atau perbarui nilai `issue` / `issuewild` agar mencakup CA baru yang sah.

---

## 5. Matriks Bukti & Status Audit

| Kondisi | Status Tiket | Bukti Wajib Dilampirkan |
| --- | --- | --- |
| `"Answer"` kosong & belum ada akses DNS | `Open / Pending DNS Admin Access` | Output DoH awal + bukti tiket eskalasi ke `<DNS_ADMIN_CONTACT>` |
| Penyedia DNS tidak mendukung record `CAA` | `Risk Accepted` (sesuai kebijakan) | Pernyataan batasan `<DNS_PROVIDER>` + persetujuan manajemen |
| `"Answer"` memuat `"type":257` & sesuai `<ALLOWED_CA>` | `Remediated / Pending Re-scan` atau `Closed` | Output DoH pasca-perubahan + hasil *re-scan* resmi (jika diwajibkan) |
