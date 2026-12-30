# SOP-SEC-SSH-003: Verifikasi, Remediasi & Penyangkalan Temuan `OpenSSH (CVE-2023-28531)`

| Atribut | Nilai |
| --- | --- |
| **ID Dokumen** | `SOP-SEC-SSH-003` |
| **Versi** | `1.0` |
| **Tanggal Efektif** | `2026-12-30` |
| **Ruang Lingkup** | Layanan OpenSSH (`22/tcp`) pada host Linux/Ubuntu internal maupun server aplikasi |
| **Klasifikasi** | Internal Operasional / Keamanan Informasi |

---

## 1. Tujuan & Batasan

SOP ini menstandardisasi langkah verifikasi versi paket aktual, pengecekan status *backport* keamanan distribusi, pembaruan aman (bila memang tertinggal), serta mekanisme penyangkalan (*false positive* / *version mismatch*) untuk temuan **`OpenSSH 8.9p1 (22/tcp) is in the affected range of CVE-2023-28531`**.

* **Aturan sanitasi:** Seluruh IP internal, *hostname*, dan kontak tim infra wajib dipisahkan ke **Tabel Parameter** saat dokumen dibagikan lintas tim atau diarsipkan.
* **Batasan teknis:**
* Pembaruan `openssh-server` **hanya melalui repositori resmi distribusi** (tidak melalui kompilasi manual *upstream* yang berisiko merusak integrasi PAM/`systemd`/kunci host).
* Temuan berbasis *banner* sering kali memicu *false positive* apabila host sebenarnya sudah menjalankan versi lebih baru (misalnya `9.6p1` pada Ubuntu 24.04 `noble`) atau sudah menerima *backport* keamanan dari vendor distribusi.



---

## 2. Variabel / Parameter yang Diasingkan

| Variabel | Keterangan | Contoh Placeholder |
| --- | --- | --- |
| `<TARGET_HOST>` | *Hostname* server yang dilaporkan *scanner* | `pilotage` |
| `<TARGET_IP>` | IP internal/publik pada laporan *scanner* | `<APP_PRIVATE_IP>` |
| `<SSH_PORT>` | Port layanan SSH yang dipindai | `22` |
| `<DISTRO_RELEASE>` | Rilis OS & repositori resmi yang digunakan | `Ubuntu 24.04 LTS (noble)` |
| `<SCANNER_NAME>` | Nama *scanner* yang memunculkan temuan | `<scanner-name>` |
| `<ADMIN_CONTACT>` | Tim/PIC pengelola server & keamanan | `<tim-infra / secops>` |

---

## 3. Prasyarat & Peran

* **Pelaksana Teknis / Sysadmin:** Akses SSH ke `<TARGET_HOST>` dengan hak `sudo` (bila perlu melakukan *upgrade* atau *restart* layanan).
* **Tim Keamanan / Auditor (`<ADMIN_CONTACT>`):** Kewenangan memvalidasi bukti *backport*/versi paket dan menjalankan *re-scan* resmi.
* **Aturan keselamatan sesi:** Jangan menutup sesi SSH aktif utama sebelum memastikan `sshd -t` lolos dan koneksi SSH baru berhasil masuk.

---

## 4. Prosedur Langkah demi Langkah

### Tahap A — Audit Versi Paket & Repositori (Terminal: `<TARGET_HOST>`)

1. Periksa versi `ssh`, paket `openssh-server` / `openssh-client` yang terpasang, serta kandidat terbaru di repositori resmi:
```bash
ssh -V
dpkg -l | grep -E "openssh-server|openssh-client"
apt-cache policy openssh-server

```


2. Periksa *banner* SSH yang benar-benar dipublikasikan di port `<SSH_PORT>` lokal:
```bash
nc -zv -w 3 127.0.0.1 <SSH_PORT> 2>&1; timeout 3 bash -c 'exec 3<>/dev/tcp/127.0.0.1/<SSH_PORT>; head -n 1 <&3'

```


3. **Evaluasi hasil:**
* Jika `Installed` **berbeda dan lebih tinggi** dari versi pada laporan (misalnya `1:9.6p1-...` saat laporan menyebut `8.9p1`) dan `Installed` = `Candidate` → Lanjut ke **Tahap D (Klasifikasi False Positive / Version Mismatch)**. Tidak perlu melakukan *upgrade*.
* Jika `Installed` lebih rendah dari `Candidate` → Lanjut ke **Tahap B**.
* Jika `Installed` masih di seri lama (misalnya `8.9p1`), cek *changelog* untuk memastikan *backport*:
```bash
apt-get changelog openssh-server 2>/dev/null | grep -iE "2023-28531|CVE-" | head -n 20 || true

```





### Tahap B — Pembaruan Aman Paket OpenSSH (Jika `Installed` < `Candidate`)

1. Perbarui indeks repositori dan tingkatkan hanya paket OpenSSH melalui jalur distribusi:
```bash
sudo apt-get update
sudo apt-get install --only-upgrade -y openssh-server openssh-client

```


2. Validasi sintaks konfigurasi sebelum *restart*:
```bash
sudo sshd -t

```


3. Jika tidak ada *error*, *restart* layanan SSH:
```bash
sudo systemctl restart ssh || sudo systemctl restart sshd
systemctl is-active ssh 2>/dev/null || systemctl is-active sshd

```


4. **Uji koneksi baru:** Buka terminal SSH terpisah ke `<TARGET_HOST>`. Jangan tutup sesi lama sebelum login baru berhasil.

### Tahap C — Mitigasi Konfigurasi Tambahan (Opsional / Hardening)

1. Jika server tidak memerlukan fitur *agent forwarding*, pastikan tidak mengaktifkan `AllowAgentForwarding yes` secara tidak perlu di `/etc/ssh/sshd_config` (atau *drop-in* `/etc/ssh/sshd_config.d/`).
2. Setelah perubahan konfigurasi, selalu jalankan `sudo sshd -t` sebelum *reload/restart* layanan.

### Tahap D — Pelaporan Audit & Penyangkalan (*False Positive*)

1. Jika hasil **Tahap A** membuktikan bahwa paket sudah di posisi terbaru (`Installed` = `Candidate`) atau versi aktual lebih baru dari laporan *scanner*, susun catatan tiket:
* **Temuan:** `OpenSSH 8.9p1 (22/tcp) is in the affected range of CVE-2023-28531`
* **Bukti aktual:** Output `ssh -V`, `dpkg -l openssh-server`, `apt-cache policy openssh-server`, dan *banner* lokal.
* **Tindakan yang diminta:** Klasifikasikan sebagai **`False Positive / Version Mismatch`** (atau *Patched via Distro Backport* bila masih di seri `8.9p1` yang sudah ter-patch) dan jalankan *re-scan* dari `<SCANNER_NAME>` pada target `<TARGET_IP>:<SSH_PORT>`.



---

## 5. Matriks Bukti & Status Audit

| Kondisi | Status Tiket | Bukti Wajib Dilampirkan |
| --- | --- | --- |
| Versi aktual lebih baru dari laporan (`9.6p1` vs `8.9p1`) & `Installed = Candidate` | `False Positive / Version Mismatch` | Output `ssh -V`, `dpkg -l`, `apt-cache policy`, & *banner* `nc`/TCP |
| Versi `8.9p1` tetapi *backport* distribusi aktif | `False Positive / Patched via Backport` | Output `apt-get changelog` + `apt-cache policy` |
| `Installed < Candidate` berhasil diperbarui & lolos *re-scan* | `Closed / Remediated` | Output `dpkg -l` pasca-upgrade + `sshd -t` + laporan *re-scan* |
| *Scanner* masih mendeteksi temuan setelah bukti lengkap | `Risk Accepted / Deferred` | Lampiran bukti teknis + persetujuan manajemen |
