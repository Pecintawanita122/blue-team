Saya susun ulang menjadi SOP operasional **Monitoring, Audit, dan Hardening SSH Server Linux (Ubuntu Server)**. Saya juga memperbaiki beberapa perintah agar hasil pemeriksaan lebih akurat, menambahkan konfigurasi SSH Key Authentication, menonaktifkan password authentication, serta implementasi Fail2ban untuk mitigasi brute-force.

SOP ini dapat digunakan sebagai dokumentasi pekerjaan Sysadmin, IT Security, maupun SOC Analyst.

**STANDARD OPERATING PROCEDURE**

# **SSH Security Monitoring & Hardening**

Monitoring Login, Audit Authentication, SSH Key, dan Fail2ban

| Informasi      | Keterangan             |
| -------------- | ---------------------- |
| Kode Dokumen   | SOP-SEC-SSH-001        |
| Versi          | 1.0                    |
| Sistem Operasi | Ubuntu Server / Debian |
| Kategori       | Server Security        |
| Klasifikasi    | Internal               |
| Status         | Draft                  |

# **1. Tujuan**

SOP ini bertujuan untuk:

1. Memantau seluruh aktivitas autentikasi SSH.
2. Mengidentifikasi login berhasil dan gagal.
3. Mendeteksi aktivitas brute-force dan akses ilegal.
4. Mengidentifikasi login langsung menggunakan akun root.
5. Memeriksa aktivitas eskalasi hak akses.
6. Mengamankan SSH menggunakan SSH Key Authentication.
7. Menonaktifkan autentikasi password melalui SSH.
8. Mengimplementasikan Fail2ban untuk membatasi percobaan login berulang.
9. Memastikan hanya IP dan pengguna yang berwenang dapat mengakses server.

# **2. Ruang Lingkup**

Pemeriksaan dilakukan terhadap:

- Ubuntu Server dan Debian.
- OpenSSH Server.
- Linux Authentication Logs.
- Systemd Journal.
- SSH Configuration.
- Network Listening Ports.
- User Account dan Privilege.
- Fail2ban.
- SSH Key Authentication.

# **3. Persiapan Sebelum Pemeriksaan**

Login ke server menggunakan akun yang memiliki hak sudo.

```bash
# Memeriksa identitas pengguna
whoami

# Memeriksa hostname server
hostname

# Memeriksa alamat IP server
hostname -I

# Memeriksa versi sistem operasi
cat /etc/os-release

# Memeriksa waktu server
timedatectl

# Memeriksa status SSH service
sudo systemctl status ssh
```

**Catatan:** Pada Ubuntu/Debian, nama service biasanya `ssh`, sedangkan pada beberapa distribusi lain menggunakan `sshd`.

Pastikan waktu server sudah benar karena waktu merupakan komponen penting dalam analisis log keamanan.

# **4. Prosedur Audit dan Monitoring SSH**

## **A. Mencari Seluruh Login SSH yang Berhasil**

Tujuan: Mengetahui seluruh autentikasi SSH yang berhasil dilakukan dalam 24 jam terakhir.

```bash
# Menampilkan login SSH yang berhasil selama 24 jam terakhir
sudo journalctl -u ssh --since "24 hours ago" --no-pager \
  | grep -E "Accepted (password|publickey|keyboard-interactive)"

# Menampilkan informasi login berhasil beserta IP sumber
sudo journalctl -u ssh --since "24 hours ago" --no-pager \
  | grep "Accepted"
```

Contoh hasil:

```plaintext
Accepted publickey for sysadmin from 192.168.1.10 port 52341 ssh2
Accepted password for administrator from 192.168.1.20 port 52342 ssh2
```

Informasi yang harus dianalisis:

| Parameter      | Keterangan               |
| -------------- | ------------------------ |
| Accepted       | Autentikasi berhasil     |
| Username       | Akun yang digunakan      |
| IP Source      | IP asal koneksi          |
| Port           | Port sumber koneksi      |
| Authentication | Password atau Public Key |
| Timestamp      | Waktu autentikasi        |

**Indikasi mencurigakan:**

- Login berasal dari IP tidak dikenal.
- Login dilakukan menggunakan akun administrator di luar jadwal kerja.
- Login menggunakan password padahal kebijakan sudah menggunakan SSH Key.
- Login menggunakan akun yang tidak dikenal.

## **B. Mencari Seluruh Percobaan Login Gagal**

Tujuan: Mengidentifikasi aktivitas brute-force, percobaan password berulang, dan penggunaan akun yang tidak valid.

```bash
# Mencari autentikasi gagal selama 24 jam terakhir
sudo journalctl -u ssh --since "24 hours ago" --no-pager \
  | grep -Ei "Failed password|Invalid user|authentication failure"

# Menampilkan 50 aktivitas terakhir
sudo journalctl -u ssh --since "24 hours ago" --no-pager \
  | grep -Ei "Failed password|Invalid user|authentication failure" \
  | tail -n 50
```

Contoh hasil:

```plaintext
Failed password for invalid user admin from 192.168.1.50 port 52123 ssh2
Failed password for root from 192.168.1.50 port 52124 ssh2
Failed password for sysadmin from 192.168.1.50 port 52125 ssh2
```

Analisis:

- IP yang melakukan percobaan login.
- Username yang ditargetkan.
- Frekuensi percobaan login.
- Waktu terjadinya percobaan.
- Apakah terdapat login berhasil setelah beberapa percobaan gagal.

**Indikasi brute-force:** Satu IP melakukan percobaan autentikasi berulang terhadap beberapa username dalam periode singkat.

## **C. Memeriksa Riwayat Login Server**

Tujuan: Memeriksa riwayat login pengguna pada server.

```bash
# Menampilkan 30 riwayat login terakhir
last -ai | head -n 30

# Menampilkan 20 login terakhir
last -n 20

# Melihat pengguna yang sedang aktif
who -a

# Melihat aktivitas pengguna yang sedang login
w
```

Informasi yang diperiksa:

- Username.
- IP sumber.
- Waktu login.
- Durasi sesi.
- Status logout.
- Aktivitas sesi yang masih berjalan.

**Catatan:** Perintah `last` membaca database `/var/log/wtmp`, sehingga hasilnya dapat digunakan sebagai pelengkap analisis journal SSH.

## **D. Memeriksa Riwayat Login yang Gagal**

Tujuan: Mengidentifikasi autentikasi gagal berdasarkan database `/var/log/btmp`.

```bash
# Menampilkan 30 riwayat login gagal terakhir
sudo lastb -ai | head -n 30

# Menampilkan 50 riwayat login gagal
sudo lastb -n 50 -ai
```

Analisis:

1. Identifikasi IP sumber.
2. Identifikasi username yang ditargetkan.
3. Periksa waktu percobaan.
4. Identifikasi pola percobaan berulang.
5. Bandingkan dengan log SSH pada journal.

Jika `lastb` tidak menampilkan data, bukan berarti server tidak pernah menerima percobaan login gagal. Pastikan pencatatan `/var/log/btmp` tersedia.

## **E. Memeriksa Konfigurasi Keamanan SSH**

Tujuan: Memastikan konfigurasi OpenSSH sesuai kebijakan keamanan.

```bash
# Menampilkan konfigurasi SSH yang berlaku
sudo sshd -T | grep -E \
"permitrootlogin|passwordauthentication|maxauthtries|pubkeyauthentication|allowusers|allowgroups|x11forwarding"
```

Parameter yang harus diperhatikan:

| Parameter              | Rekomendasi |
| ---------------------- | ----------- |
| permitrootlogin        | no          |
| passwordauthentication | no          |
| maxauthtries           | 3           |
| pubkeyauthentication   | yes         |
| x11forwarding          | no          |

Penjelasan:

- `PermitRootLogin no`: Melarang login SSH langsung menggunakan akun root.
- `PasswordAuthentication no`: Menonaktifkan autentikasi password SSH.
- `MaxAuthTries 3`: Membatasi jumlah percobaan autentikasi per koneksi.
- `PubkeyAuthentication yes`: Mengizinkan autentikasi menggunakan SSH Key.
- `X11Forwarding no`: Menonaktifkan forwarding X11 jika tidak diperlukan.

Catatan: `sshd -T` menampilkan konfigurasi efektif, tetapi aturan `Match` tertentu dapat memerlukan pemeriksaan tambahan menggunakan `sshd -T -C` dengan parameter koneksi yang sesuai.

## **F. Memeriksa Koneksi Jaringan dan Listening Port**

Tujuan: Mengidentifikasi koneksi aktif serta port yang sedang terbuka pada server.

```bash
# Menampilkan koneksi TCP dan UDP beserta proses terkait
sudo ss -tunap

# Menampilkan 50 baris pertama
sudo ss -tunap | head -n 50

# Menampilkan seluruh port yang sedang listening
sudo ss -tulnp

# Menampilkan koneksi TCP yang sedang established
sudo ss -tnp state established

# Menampilkan koneksi SSH pada port 22
sudo ss -tnp | grep ':22'
```

Analisis:

- Port yang sedang listening.
- IP remote yang terhubung.
- Proses yang menggunakan port.
- Koneksi SSH yang tidak dikenal.
- Service yang berjalan tanpa kebutuhan operasional.

Jangan langsung memblokir port sebelum memastikan fungsi service tersebut.

## **G. Memeriksa Login Root dan Eskalasi Hak Akses**

Tujuan: Mengidentifikasi login root dan aktivitas penggunaan hak akses administrator.

```bash
# Mencari aktivitas SSH terkait root selama 48 jam terakhir
sudo journalctl -u ssh --since "48 hours ago" --no-pager \
  | grep -iE "root|Accepted|Failed|Invalid"

# Memeriksa aktivitas sudo
sudo journalctl _COMM=sudo --since "48 hours ago" --no-pager

# Memeriksa aktivitas sudo berdasarkan log autentikasi
sudo grep -iE "sudo:|su:" /var/log/auth.log | tail -n 50

# Melihat user yang memiliki hak sudo
getent group sudo

# Memeriksa pengguna yang sedang login
who -a
```

Hal yang harus diidentifikasi:

1. Apakah ada login langsung menggunakan akun root?
2. Apakah ada pengguna menjalankan sudo tanpa otorisasi?
3. Apakah terdapat aktivitas `su` yang tidak dikenal?
4. Apakah ada akun baru yang memperoleh hak administrator?
5. Apakah terdapat aktivitas administratif di luar jadwal kerja?

Catatan: Login root melalui SSH dan aktivitas eskalasi privilege adalah dua aktivitas berbeda. Perintah `journalctl -u ssh` tidak cukup untuk mendeteksi seluruh aktivitas sudo.

## **H. Monitoring Log Layanan Server**

Tujuan: Mengidentifikasi error, timeout, dan aktivitas mencurigakan pada layanan server yang dapat berkaitan dengan gangguan sistem atau insiden keamanan.

```bash
# Mengambil log selama 48 jam terakhir
sudo journalctl --since "48 hours ago" --no-pager \
  | grep -iE "backup|mysqld|exporter|wazuh|timeout|latency" \
  | tail -n 50
```

Jika ingin menghilangkan informasi timestamp, hostname, dan nama proses agar hasil lebih mudah dibaca:

```bash
# Menggunakan output format cat agar hanya isi pesan log yang ditampilkan
sudo journalctl --since "48 hours ago" \
  -o cat --no-pager \
  | grep -iE "backup|mysqld|exporter|wazuh|timeout|latency" \
  | tail -n 50
```

Analisis:

- Service mengalami timeout.
- Kegagalan backup.
- Exporter tidak dapat mengirimkan metric.
- Service restart berulang.
- Error koneksi database.
- Indikasi aktivitas tidak biasa.

# **5. Implementasi SSH Key Authentication**

Security Hardening

Tujuan: Mengganti autentikasi password dengan autentikasi menggunakan pasangan public key dan private key.

## **A. Membuat SSH Key pada Client**

Jalankan pada komputer administrator atau client, bukan pada server tujuan.

```bash
# Membuat SSH Key menggunakan algoritma Ed25519
ssh-keygen -t ed25519 -a 100 -C "admin-server"

# Lokasi penyimpanan default:
# ~/.ssh/id_ed25519
# ~/.ssh/id_ed25519.pub
```

Keterangan:

- `ed25519`: Algoritma kunci modern.
- `-a 100`: Jumlah iterasi KDF untuk perlindungan passphrase private key.
- `-C`: Memberikan komentar pada public key.

Saat diminta passphrase, disarankan menggunakan passphrase yang kuat.

**Penting:** Private key tidak boleh dibagikan atau dikirim ke server. Hanya public key yang dipasang pada server.

## **B. Mengirim Public Key ke Server**

```bash
# Mengirim public key ke server
ssh-copy-id -i ~/.ssh/id_ed25519.pub sysadmin@192.168.1.100
```

Ganti:

- `sysadmin`: Username server.
- `192.168.1.100`: IP server tujuan.

Jika `ssh-copy-id` tidak tersedia, public key dapat ditambahkan secara manual ke file:

```bash
# Pada server tujuan
mkdir -p ~/.ssh

# Membatasi akses direktori SSH
chmod 700 ~/.ssh

# Tambahkan isi public key ke authorized_keys
nano ~/.ssh/authorized_keys

# Membatasi izin file public key
chmod 600 ~/.ssh/authorized_keys
```

Pastikan file dan direktori dimiliki oleh user yang benar.

## **C. Menguji SSH Key**

Dari komputer client:

```bash
# Login menggunakan private key
ssh -i ~/.ssh/id_ed25519 sysadmin@192.168.1.100
```

Verifikasi:

1. Login berhasil menggunakan SSH Key.
2. Tidak ada permintaan password akun server.
3. Passphrase private key tetap boleh diminta.
4. Pastikan administrator memiliki akses sudo.
5. Pastikan koneksi dapat digunakan kembali.

Jangan menonaktifkan autentikasi password sebelum pengujian ini berhasil.

# **6. Menonaktifkan Login Password SSH**

Perubahan konfigurasi kritis

Tujuan: Mencegah autentikasi SSH menggunakan password.

## **A. Backup Konfigurasi SSH**

```bash
# Membuat backup konfigurasi utama
sudo cp /etc/ssh/sshd_config \
/etc/ssh/sshd_config.backup

# Memeriksa konfigurasi utama
sudo nano /etc/ssh/sshd_config
```

## **B. Mengatur Konfigurasi SSH**

Tambahkan atau sesuaikan parameter berikut pada konfigurasi utama, dengan memastikan tidak ada konfigurasi `Match` atau file konfigurasi tambahan yang mengubah nilai efektif.

```bash
# Menonaktifkan login langsung sebagai root
PermitRootLogin no

# Menonaktifkan autentikasi password
PasswordAuthentication no

# Menonaktifkan autentikasi challenge-response berbasis password
KbdInteractiveAuthentication no

# Mengaktifkan autentikasi SSH Key
PubkeyAuthentication yes

# Membatasi percobaan autentikasi
MaxAuthTries 3

# Menonaktifkan X11 Forwarding
X11Forwarding no
```

Jika server menggunakan mekanisme PAM, jangan menonaktifkan PAM secara sembarangan. Pastikan autentikasi SSH Key dan proses account/session tetap berfungsi.

## **C. Validasi Konfigurasi**

```bash
# Memeriksa kesalahan konfigurasi SSH
sudo sshd -t

# Jika tidak ada output, konfigurasi lolos pemeriksaan sintaks

# Memeriksa konfigurasi efektif
sudo sshd -T | grep -E \
"permitrootlogin|passwordauthentication|kbdinteractiveauthentication|pubkeyauthentication|maxauthtries"
```

## **D. Reload SSH**

```bash
# Reload konfigurasi SSH tanpa menghentikan service
sudo systemctl reload ssh

# Memeriksa status service
sudo systemctl status ssh
```

**WAJIB:** Pertahankan sesi SSH lama tetap terbuka. Buka terminal baru dan uji login menggunakan SSH Key. Jangan tutup sesi lama sebelum dipastikan akses baru berhasil dan akses sudo berfungsi.

# **7. Implementasi Fail2ban**

Brute Force Protection

Fail2ban digunakan untuk mendeteksi percobaan login gagal berulang dan melakukan pemblokiran sementara terhadap IP sumber berdasarkan log.

## **A. Instalasi Fail2ban**

```bash
# Memperbarui daftar repository
sudo apt update

# Menginstal Fail2ban
sudo apt install fail2ban -y

# Mengaktifkan service Fail2ban
sudo systemctl enable --now fail2ban

# Memeriksa status service
sudo systemctl status fail2ban
```

## **B. Membuat Konfigurasi Jail**

Jangan mengubah `jail.conf` secara langsung. Gunakan `jail.local`.

```bash
# Membuat file konfigurasi lokal Fail2ban
sudo nano /etc/fail2ban/jail.local
```

Masukkan konfigurasi:

```ini
[DEFAULT]

# Durasi pemblokiran IP
bantime = 3600

# Periode penghitungan kegagalan
findtime = 600

# Jumlah percobaan login gagal
maxretry = 5

# Menggunakan backend systemd untuk membaca journal
backend = systemd

# Jangan memblokir localhost
ignoreip = 127.0.0.1/8 ::1


[sshd]

# Mengaktifkan proteksi SSH
enabled = true

# Service SSH
port = ssh

# Filter autentikasi SSH
filter = sshd

# Membaca log SSH dari systemd journal
backend = systemd

# Maksimal 5 kegagalan
maxretry = 5

# Pemblokiran selama 1 jam
bantime = 3600

# Periode penghitungan 10 menit
findtime = 600
```

Penjelasan konfigurasi:

| Parameter | Nilai   | Fungsi                        |
| --------- | ------- | ----------------------------- |
| bantime   | 3600    | Blokir selama 1 jam           |
| findtime  | 600     | Periode penghitungan 10 menit |
| maxretry  | 5       | Maksimal 5 kegagalan          |
| backend   | systemd | Membaca systemd journal       |
| enabled   | true    | Mengaktifkan jail SSH         |

**Perhatian:** Jika menggunakan IP administrator yang tetap, pastikan aturan akses dan pengecualian IP sudah sesuai. Jangan memasukkan jaringan yang terlalu luas ke dalam `ignoreip`.

## **C. Restart Fail2ban**

```bash
# Restart service Fail2ban
sudo systemctl restart fail2ban

# Memeriksa status service
sudo systemctl status fail2ban

# Memeriksa seluruh jail aktif
sudo fail2ban-client status

# Memeriksa jail SSH
sudo fail2ban-client status sshd
```

## **D. Memeriksa IP yang Diblokir**

```bash
# Melihat status jail SSH
sudo fail2ban-client status sshd

# Melihat daftar IP yang diblokir
sudo fail2ban-client get sshd banip
```

## **E. Unban IP**

Jika IP administrator terblokir karena kesalahan autentikasi:

```bash
# Membuka blokir IP tertentu
sudo fail2ban-client set sshd unbanip 192.168.1.50
```

Ganti IP dengan alamat yang telah diverifikasi sebagai IP administrator yang sah.

## **F. Monitoring Log Fail2ban**

```bash
# Melihat log Fail2ban
sudo journalctl -u fail2ban --since "24 hours ago" --no-pager

# Monitoring secara real-time
sudo journalctl -u fail2ban -f

# Memeriksa log file jika tersedia
sudo tail -f /var/log/fail2ban.log
```

# **8. Monitoring dan Verifikasi Setelah Hardening**

Setelah SSH Key, konfigurasi SSH, dan Fail2ban diterapkan, lakukan pemeriksaan ulang.

```bash
# 1. Memeriksa status SSH
sudo systemctl status ssh

# 2. Memeriksa konfigurasi SSH efektif
sudo sshd -T | grep -E \
"permitrootlogin|passwordauthentication|maxauthtries|pubkeyauthentication"

# 3. Memeriksa login berhasil
sudo journalctl -u ssh --since "24 hours ago" --no-pager \
  | grep "Accepted"

# 4. Memeriksa login gagal
sudo journalctl -u ssh --since "24 hours ago" --no-pager \
  | grep -Ei "Failed password|Invalid user"

# 5. Memeriksa status Fail2ban
sudo fail2ban-client status sshd

# 6. Memeriksa port SSH
sudo ss -tulnp | grep ssh

# 7. Memeriksa pengguna yang sedang login
who -a

# 8. Memeriksa aktivitas sudo
sudo journalctl _COMM=sudo --since "24 hours ago" --no-pager
```

# **9. Prosedur Incident Response Jika Ditemukan Login Mencurigakan**

**Alur penanganan aktivitas SSH mencurigakan**

1. **Detection**

   Identifikasi IP, username, timestamp, dan pola autentikasi.
2. **Analysis**

   Korelasikan journal SSH, `last`, `lastb`, sudo, dan network connection.
3. **Containment**

   Blokir IP berbahaya melalui firewall atau Fail2ban setelah verifikasi.
4. **Eradication**

   Nonaktifkan akun tidak sah, hapus SSH key tidak dikenal, dan periksa persistence.
5. **Recovery**

   Reset kredensial, rotasi SSH key jika diperlukan, dan validasi integritas sistem.
6. **Reporting**

   Buat laporan insiden dan dokumentasikan bukti.

### **Contoh tindakan jika terdapat login tidak dikenal**

```bash
# Memeriksa informasi akun mencurigakan
id suspicious_user

# Memeriksa SSH authorized_keys
sudo cat /home/suspicious_user/.ssh/authorized_keys

# Memeriksa proses milik pengguna
ps -u suspicious_user -f

# Memeriksa aktivitas login pengguna
sudo last -ai | grep suspicious_user

# Memeriksa aktivitas sudo
sudo grep -i "suspicious_user" /var/log/auth.log
```

Jika akun terbukti disalahgunakan:

```bash
# Mengunci akun pengguna
sudo passwd -l suspicious_user

# Mengakhiri sesi pengguna setelah dampak diperhitungkan
sudo pkill -KILL -u suspicious_user
```

Untuk insiden serius, simpan log dan bukti terlebih dahulu jika memungkinkan. Periksa juga cron, systemd service, authorized_keys, perubahan konfigurasi, dan proses yang tidak dikenal. Jangan hanya mengandalkan pemblokiran IP karena penyerang dapat menggunakan alamat lain.

# **10. Checklist Audit Keamanan SSH**

**SSH Security Audit**

0/18

Hostname dan IP server telah diverifikasi

Waktu server sudah sesuai

Login SSH berhasil telah diperiksa

Login SSH gagal telah diperiksa

Riwayat login last telah diperiksa

Riwayat login gagal lastb telah diperiksa

Konfigurasi PermitRootLogin telah diperiksa

Konfigurasi PasswordAuthentication telah diperiksa

MaxAuthTries telah diperiksa

SSH Key telah dibuat dan diuji

Password Authentication telah dinonaktifkan

SSH service berjalan normal

Listening port telah diperiksa

Aktivitas sudo dan eskalasi privilege telah diperiksa

Fail2ban telah diinstal dan aktif

Jail SSH telah aktif

IP yang diblokir telah diperiksa

Bukti audit dan hasil pemeriksaan telah didokumentasikan

Reset checklist

# **11. Format Laporan Audit SSH**

Gunakan format berikut untuk dokumentasi hasil pemeriksaan server.

# SSH Security Audit Report

## 1. Informasi Server

- Hostname:
- IP Address:
- Operating System:
- Audit Date:
- Auditor:
- SSH Port:

## 2. Hasil Pemeriksaan Login

- Total Successful Login:
- Total Failed Login:
- Unknown Source IP:
- Suspicious Username:
- Root Login:
- Suspicious Sudo Activity:

## 3. Hasil Pemeriksaan Konfigurasi

| Parameter              | Expected | Actual | Status |
| ---------------------- | -------- | ------ | ------ |
| PermitRootLogin        | no       | <br>   | <br>   |
| PasswordAuthentication | no       | <br>   | <br>   |
| PubkeyAuthentication   | yes      | <br>   | <br>   |
| MaxAuthTries           | 3        | <br>   | <br>   |

## 4. Hasil Pemeriksaan Fail2ban

- Service Status:
- SSH Jail Status:
- Max Retry:
- Ban Time:
- IP Banned:

## 5. Temuan Keamanan

- Temuan:
- Severity:
- Source IP:
- Timestamp:
- Evidence:

## 6. Tindakan Perbaikan

- SSH Key Authentication
- Disable Password Authentication
- Disable Root Login
- Enable Fail2ban
- Block Malicious IP
- Remove Unauthorized SSH Key
- Review Sudo Activity
- Verify SSH Configuration

## 7. Kesimpulan

- Overall Security Status:
- Risk Level:
- Recommendation:
- Follow-up:

## 8. Approval

- Auditor:
- System Administrator:
- IT Security Manager:

# **12. Referensi Dokumentasi**

- [OpenSSH – sshd_config Manual](https://man.openbsd.org/sshd_config?utm_source=chatgpt.com)
- [OpenSSH – ssh-keygen Manual](https://man.openbsd.org/ssh-keygen?utm_source=chatgpt.com)
- [Fail2ban Official Repository](https://github.com/fail2ban/fail2ban?utm_source=chatgpt.com)
- [Ubuntu Server – OpenSSH Security](https://documentation.ubuntu.com/server/how-to/security/openssh-server/?utm_source=chatgpt.com)
- [CIS Ubuntu Linux Benchmark](https://www.cisecurity.org/benchmark/ubuntu_linux?utm_source=chatgpt.com)
