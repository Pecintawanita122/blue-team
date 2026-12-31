## Standard Operating Procedure (SOP) Penanganan Kerentanan OpenSSH (CVE-2023-28531)

**Nomor Dokumen:** SOP-SEC-SSH-01

**Topik:** Validasi dan Remediasi Kerentanan *OpenSSH 8.9p1 (22/tcp) – CVE-2023-28531*

**Platform Pemindai:** `[Nama_Aplikasi_Scanner]`

**Target Aset:** `[Nama_Host]` / `[IP_Address_Target]` (Port `22/tcp`)

---

### 1. Tujuan & Ruang Lingkup

SOP ini menjadi panduan standar untuk memvalidasi temuan kerentanan **CVE-2023-28531** (*OpenBSD OpenSSH 8.9 – 9.2 Restriction Bypass Vulnerability*) dari hasil pemindaian `[Nama_Aplikasi_Scanner]` pada layanan SSH (`22/tcp`), membedakan antara temuan valid dengan *false positive*/*stale data*, serta mengeksekusi langkah remediasi yang aman tanpa memutus akses operasional server.

### 2. Prasyarat & Pencegahan Risiko

* Akses konsol darurat (VNC, IPMI, atau Serial Console) tersedia sebelum melakukan perubahan atau *restart* pada layanan SSH.
* Sesi SSH aktif tidak ditutup sebelum sesi baru berhasil diverifikasi.
* Perintah dieksekusi menggunakan hak akses administrator (`sudo` atau `root`).

---

### 3. Prosedur Verifikasi (Validasi Temuan)

Sebelum melakukan pembaruan paket, pastikan apakah server benar-benar terdampak atau hanya terdeteksi berdasarkan *banner* lama.

1. **Cek *Banner* SSH Aktif pada Port Target**
Uji respons langsung dari jaringan untuk memastikan versi yang terekspos:
```bash
nc -w 3 [IP_Address_Target] 22

```


*(Alternatif menggunakan mode verbose SSH)*:
```bash
ssh -oBatchMode=yes -v [IP_Address_Target] -p 22 2>&1 | head -n 5

```


*Catat output* `SSH-2.0-OpenSSH_...` *yang muncul.*
2. **Cek Versi Paket & Riwayat *Backport* Patch Distribusi**
Periksa versi paket yang terpasang beserta catatan perbaikan keamanan (*changelog*) dari vendor OS (contoh untuk Debian/Ubuntu):
```bash
dpkg -l | grep -E 'openssh-(client|server)'
zgrep -i "28531" /usr/share/doc/openssh-server/changelog.Debian.gz /usr/share/doc/openssh-client/changelog.Debian.gz 2>/dev/null

```


*(Untuk distribusi berbasis RHEL/CentOS/Rocky Linux, gunakan)*:
```bash
rpm -qa | grep openssh
rpm -q --changelog openssh-server | grep -i "28531"

```


3. **Evaluasi Hasil**
* **Kategori A (Valid / Belum Dipatch):** Versi berada di rentang `8.9 – 9.2` dan tidak ada entri `CVE-2023-28531` pada *changelog*. Lanjutkan ke **Bagian 4 (Langkah Penanggulangan)**.
* **Kategori B (False Positive / Sudah Dipatch):** Versi sudah `9.3+` (misalnya `9.6p1`) **atau** *changelog* sudah memuat entri `CVE-2023-28531` (*backport* resmi vendor). Langsung menuju **Bagian 5 (Penutupan & Dokumentasi)**.



---

### 4. Langkah Penanggulangan (Remediasi)

*(Hanya dilakukan jika hasil evaluasi masuk **Kategori A**.)*

1. **Perbarui Paket OpenSSH via Repositori Resmi**
Hindari mengompilasi binary OpenSSH secara manual di server produksi karena menyulitkan pemeliharaan patch keamanan berikutnya.
* **Debian/Ubuntu:**
```bash
sudo apt update
sudo apt install --only-upgrade openssh-server openssh-client

```


* **RHEL/Rocky/AlmaLinux:**
```bash
sudo dnf update openssh-server openssh-clients

```




2. **Validasi Konfigurasi & *Restart* Layanan**
```bash
sudo sshd -t

```


Jika tidak ada pesan error, *restart* layanan SSH:
```bash
sudo systemctl restart ssh
# atau pada distro RHEL-based:
sudo systemctl restart sshd

```


3. **Uji Konektivitas & Status Layanan**
* Pastikan layanan berjalan normal: `sudo systemctl status ssh` (atau `sshd`).
* Buka terminal baru dan lakukan tes login SSH ke `[IP_Address_Target]` sebelum menutup sesi terminal lama.


4. **Hardening Pendukung (Mitigasi Risiko)**
Jika fitur *agent forwarding* tidak dibutuhkan pada server, nonaktifkan di `/etc/ssh/sshd_config`:
```text
AllowAgentForwarding no

```


Lalu jalankan ulang `sudo sshd -t && sudo systemctl reload ssh`.

---

### 5. Penutupan Tiket & Dokumentasi di `[Nama_Aplikasi_Scanner]`

1. Jalankan pemindaian ulang (*rescan*) pada `[IP_Address_Target]` port `22/tcp`.
2. Jika status pada `[Nama_Aplikasi_Scanner]` masih menunjukkan temuan karena pembacaan *banner* lama (*false positive* atau *stale data*), lampirkan bukti berikut pada tiket remediasi:
* Tangkapan layar / output *banner* live dari `[IP_Address_Target]:22`.
* Output versi paket `openssh-server` & `openssh-client` terpasang.
* Output entri `[CVE-2023-28531]` dari *changelog* resmi distribusi OS.


3. **Template Catatan Penutupan:**
> **Status:** Mitigated / False Positive (Outdated Scan Data)
> **Aset:** `[Nama_Host]` (`[IP_Address_Target]:22`)
> **Verifikasi:** Pengecekan langsung menunjukkan layanan SSH berjalan pada versi `[Versi_OpenSSH_Aktual]` (bukan `8.9p1`). Paket terpasang adalah `[Versi_Paket_OS]` dan catatan keamanan distribusi (`changelog`) telah memuat perbaikan `[CVE-2023-28531]`. Mohon lakukan *rescan* atau penutupan temuan.
