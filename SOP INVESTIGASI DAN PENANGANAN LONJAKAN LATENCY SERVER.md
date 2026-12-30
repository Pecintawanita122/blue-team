# STANDARD OPERATING PROCEDURE (SOP)
# INVESTIGASI DAN PENANGANAN LONJAKAN LATENCY SERVER

## 1. INFORMASI DOKUMEN

| Parameter | Keterangan |
|---|---|
| Nama Dokumen | SOP Investigasi dan Penanganan Lonjakan Latency Server |
| Kode Dokumen | SOP-IT-INFRA-001 |
| Divisi | IT Infrastructure / IT Operations |
| Kategori | Server Administration & Network Troubleshooting |
| Sistem Operasi | Linux (Ubuntu/Debian) |
| Database | MySQL / MariaDB |
| Monitoring | Monitoring Agent / Exporter |
| Versi | 1.0 |
| Status | Draft |

---

## 2. TUJUAN

SOP ini dibuat sebagai panduan standar untuk melakukan investigasi dan penanganan kenaikan latency pada server Linux.

Tujuan pelaksanaan:

1. Mengidentifikasi penyebab kenaikan latency pada server.
2. Memeriksa penggunaan CPU, RAM, swap, dan disk I/O.
3. Menganalisis aktivitas database MySQL/MariaDB.
4. Mengidentifikasi kemungkinan gangguan jaringan dan packet drop.
5. Memeriksa aktivitas cron job, backup, dan systemd timer.
6. Melakukan tindakan mitigasi berdasarkan hasil investigasi.
7. Memastikan kondisi server kembali stabil setelah perbaikan.

## 3. RUANG LINGKUP

Pemeriksaan meliputi:

- Identifikasi server dan kondisi resource.
- Penggunaan CPU, RAM, dan swap.
- Disk I/O dan load average.
- Database MySQL/MariaDB.
- Network interface dan konektivitas.
- Packet drop dan kernel networking.
- Cron job dan systemd timer.
- Aktivitas backup dan snapshot.
- Monitoring agent dan exporter.
- Sinkronisasi waktu UTC dan WIB.
- Verifikasi setelah tindakan perbaikan.

## 4. IDENTIFIKASI SERVER

Sebelum melakukan investigasi, identifikasi server yang mengalami kenaikan latency.

| Parameter | Keterangan |
|---|---|
| Hostname | `<HOSTNAME>` |
| IP Address | `<IP_SERVER>` |
| Operating System | `<LINUX_DISTRIBUTION>` |
| Network Interface | `<INTERFACE>` |
| Gateway | `<IP_GATEWAY>` |
| Database Host | `<HOST_DATABASE>` |
| Waktu Insiden | `<TIMESTAMP>` |
| Zona Waktu | `<TIMEZONE>` |

### 4.1 Periksa hostname

```bash
# Menampilkan hostname server
hostname

# Menampilkan IP address server
hostname -I

# Menampilkan seluruh interface jaringan
ip addr show
```

### 4.2 Periksa kondisi resource

```bash
# Melihat uptime dan load average
uptime

# Melihat penggunaan RAM dan swap
free -h

# Melihat proses dengan penggunaan CPU tertinggi
ps aux --sort=-%cpu | head -n 15

# Melihat proses dengan penggunaan RAM tertinggi
ps aux --sort=-%mem | head -n 15
```

**Kriteria verifikasi:**

- Load average tidak meningkat secara tidak wajar.
- RAM available masih mencukupi.
- Tidak terdapat proses yang menggunakan CPU secara berlebihan.
- Tidak terjadi saturasi resource.

---

## 5. PROSEDUR INVESTIGASI

### 5.1 Pemeriksaan Cron Job dan Systemd Timer

**Tujuan:** Mengidentifikasi aktivitas terjadwal yang berpotensi menyebabkan kenaikan latency, seperti backup, pembersihan file, dan monitoring.

**Langkah pemeriksaan:**

```bash
# Memeriksa aktivitas cron dan sistem
grep -iE "cron|backup|mysql|mariadb|oom|kill" \
/var/log/syslog /var/log/messages 2>/dev/null | tail -n 50

# Memeriksa cron job user saat ini
crontab -l

# Memeriksa cron job user tertentu
sudo crontab -u <USERNAME> -l

# Melihat direktori cron sistem
ls -la /etc/cron* /etc/cron.d/

# Membaca konfigurasi cron utama
cat /etc/crontab

# Membaca konfigurasi cron tambahan
cat /etc/cron.d/* 2>/dev/null

# Melihat seluruh systemd timer
systemctl list-timers --all --no-pager
```

**Kriteria verifikasi:**

- Jadwal cron berhasil ditampilkan.
- Systemd timer berhasil diperiksa.
- Aktivitas backup dan maintenance dapat diidentifikasi.
- Waktu eksekusi dapat dibandingkan dengan waktu kejadian latency.

### 5.2 Pemeriksaan Disk I/O, CPU, dan Load Average

**Tujuan:** Mengetahui apakah kenaikan latency berhubungan dengan aktivitas disk, CPU, atau antrean I/O.

```bash
# Memantau statistik disk I/O setiap 2 detik sebanyak 10 kali
iostat -xz 2 10

# Melihat load average server
uptime

# Melihat penggunaan RAM dan swap
free -h

# Melihat proses dengan penggunaan CPU tertinggi
ps -eo pid,ppid,cmd,%cpu,%mem --sort=-%cpu | head -n 15
```

**Parameter yang diperhatikan:**

| Parameter | Keterangan |
|---|---|
| %util | Persentase waktu disk sibuk |
| await | Rata-rata waktu tunggu I/O |
| r/s | Operasi baca per detik |
| w/s | Operasi tulis per detik |
| aqu-sz | Panjang antrean I/O |
| %iowait | Waktu CPU menunggu I/O |

**Kriteria verifikasi:**

- Tidak terdapat antrean disk yang meningkat secara tidak wajar.
- Nilai await diperiksa.
- Penggunaan CPU dan iowait diperiksa.
- Proses dengan penggunaan resource tinggi berhasil diidentifikasi.

### 5.3 Pemeriksaan Database MySQL/MariaDB

**Tujuan:** Memastikan apakah kenaikan latency disebabkan oleh query database, koneksi aktif, lock, atau aktivitas internal InnoDB.

```bash
# Memeriksa status service MySQL/MariaDB
systemctl status mysql mariadb 2>/dev/null | head -n 15

# Memeriksa port database
ss -tulpn | grep -E "3306|33060"

# Melihat seluruh query dan koneksi aktif
sudo mysql -e "SHOW FULL PROCESSLIST;"

# Memeriksa status internal InnoDB
sudo mysql -e "SHOW ENGINE INNODB STATUS\G"

# Memeriksa jumlah thread yang sedang berjalan
sudo mysql -e "SHOW GLOBAL STATUS LIKE 'Threads_running';"

# Memeriksa jumlah slow query
sudo mysql -e "SHOW GLOBAL STATUS LIKE 'Slow_queries';"

# Memeriksa konfigurasi slow query log
sudo mysql -e "SHOW GLOBAL VARIABLES LIKE 'slow_query_log%';"
```

Jika menggunakan autentikasi password:

```bash
# Mengakses database menggunakan username dan password
mysql -u <DB_USERNAME> -p
```

**Kriteria verifikasi:**

- Database berjalan normal.
- Query aktif dapat ditampilkan.
- Tidak ditemukan lock berkepanjangan.
- Jumlah koneksi dan thread diperiksa.
- Status slow query log diketahui.

### 5.4 Pemeriksaan Error Log dan Slow Query Log

**Tujuan:** Mengidentifikasi error database dan query dengan waktu eksekusi tinggi.

```bash
# Memeriksa error log MySQL/MariaDB
tail -n 60 /var/log/mysql/error.log /var/log/mysqld.log 2>/dev/null

# Menampilkan 10 query dengan waktu eksekusi tertinggi
mysqldumpslow -s t -t 10 /var/log/mysql/mysql-slow.log 2>/dev/null

# Alternatif jika mysqldumpslow tidak menghasilkan data
tail -n 50 /var/log/mysql/mysql-slow.log 2>/dev/null
```

**Kriteria verifikasi:**

- Error dan warning database berhasil diperiksa.
- Slow query dapat diidentifikasi apabila log tersedia.
- Query dengan waktu eksekusi tinggi dicatat.

### 5.5 Pemeriksaan Backup, Snapshot, dan Monitoring Agent

**Tujuan:** Mengetahui apakah aktivitas backup, snapshot, atau monitoring bertepatan dengan kenaikan latency.

```bash
# Memeriksa aktivitas backup dan monitoring dalam 24 jam terakhir
journalctl --since "24 hours ago" --no-pager \
| grep -iE "backup|mysqld|exporter|wazuh|timeout|latency" \
| tail -n 50

# Memeriksa log kernel pada rentang waktu insiden
sudo journalctl -k \
--since "<START_TIMESTAMP>" \
--until "<END_TIMESTAMP>" \
--no-pager

sudo journalctl -k \
--since "2026-12-28 21:05:00" \
--until "2026-12-28 21:10:00" \
--no-pager

# 1. Cari amaran berkaitan split lock (pengurangan kelajuan buatan oleh kernel)
sudo journalctl -k --since "2026-12-28 21:05:00" --until "2026-12-28 21:10:00" --no-pager | grep -i "split_lock\|split lock"

# 2. Cari ralat IO/penyekatan
sudo journalctl -k --since "2026-12-28 21:05:00" --until "2026-12-28 21:10:00" --no-pager | grep -iE "block|scsi|io_scheduler|timeout|error"

# 3. Cari penyebab berkaitan rangkaian/pengurusan interrupt
sudo journalctl -k --since "2026-12-28 21:05:00" --until "2026-12-28 21:10:00" --no-pager | grep -iE "eth|nic|irq|softirq|net"

# cek juga sama ada journald simpan log kernel (sebab -k tadi kosong)
journalctl --since "2026-12-29 03:55:00" --until "2026-12-29 04:15:00" --no-pager | grep -i "kernel"

# cek konfigurasi journald
grep -E "^Storage|^SystemMaxUse|^MaxRetentionSec" /etc/systemd/journald.conf
```

**Kriteria verifikasi:**

- Aktivitas backup berhasil diidentifikasi.
- Log monitoring diperiksa.
- Tidak terdapat timeout atau error yang bertepatan dengan insiden.

### 5.6 Pemeriksaan Riwayat Disk I/O Menggunakan Sysstat

**Tujuan:** Melihat kondisi disk dan load average pada waktu kejadian sebelumnya.

```bash
# Memeriksa arsip sysstat
ls -lah /var/log/sysstat/

# Memeriksa histori aktivitas disk
sar -b -f /var/log/sysstat/sa<DAY> \
-s <START_TIME> -e <END_TIME>

# Memeriksa histori load average
sar -q -f /var/log/sysstat/sa<DAY> \
-s <START_TIME> -e <END_TIME>
```

Jika arsip tidak tersedia:

```bash
# Memeriksa status sysstat
systemctl status sysstat

# Memeriksa konfigurasi pengumpulan data
cat /etc/default/sysstat

# Alternatif pemeriksaan disk secara langsung
iostat -xz 2 5
```

**Catatan:** iostat hanya menunjukkan kondisi saat ini, bukan histori sebelumnya.

**Kriteria verifikasi:**

- Arsip sysstat tersedia.
- Data I/O dan load average dapat dibaca.
- Jika arsip tidak tersedia, keterbatasan data dicatat.

### 5.7 Pemeriksaan Koneksi Database Remote

**Tujuan:** Memastikan apakah database berada pada server lokal atau server berbeda.

```bash
# Memeriksa service database lokal
systemctl status mysql mariadb 2>/dev/null

# Memeriksa port database lokal
ss -tulpn | grep -E "3306|33060"

# Menguji konektivitas ke database remote
ping -c 5 <IP_DATABASE>

# Menguji koneksi TCP ke port database
nc -zv -w 3 <IP_DATABASE> 3306
```

**Kriteria verifikasi:**

- Lokasi database diketahui.
- Konektivitas jaringan berhasil diperiksa.
- Koneksi TCP ke port database berhasil atau gagal dicatat.

### 5.8 Pemeriksaan Network dan Packet Drop

**Tujuan:** Mengidentifikasi kemungkinan gangguan jaringan, packet loss, atau antrean paket pada interface.

```bash
# Menguji jalur jaringan menuju gateway
mtr -rw -c 20 <IP_GATEWAY>

# Menguji jalur jaringan menuju target
mtr -rw -c 20 <IP_TARGET>

# Memeriksa statistik interface jaringan
ip -s link show <INTERFACE>

# Memeriksa konfigurasi ring buffer
sudo ethtool -g <INTERFACE>

# Memeriksa statistik kernel networking
cat /proc/net/softnet_stat
```

**Parameter yang diperhatikan:**

| Parameter | Keterangan |
|---|---|
| RX errors | Kesalahan paket masuk |
| RX dropped | Paket masuk yang dibuang |
| TX errors | Kesalahan paket keluar |
| TX dropped | Paket keluar yang dibuang |
| Ring buffer | Kapasitas antrean paket interface |
| softnet_stat | Statistik pemrosesan paket kernel |

**Kriteria verifikasi:**

- Tidak terdapat packet loss signifikan pada tujuan akhir.
- RX/TX errors diperiksa.
- RX/TX dropped diperiksa.
- Statistik kernel networking dianalisis.

### 5.9 Mitigasi Antrean Paket Kernel

**Tujuan:** Menyesuaikan kapasitas antrean paket kernel apabila hasil investigasi menunjukkan indikasi microburst atau antrean paket tidak mencukupi.

```bash
# Memeriksa konfigurasi netdev_max_backlog
sysctl net.core.netdev_max_backlog

# Mengubah konfigurasi sementara menjadi 16384
sudo sysctl -w net.core.netdev_max_backlog=16384

# Memverifikasi perubahan
sysctl net.core.netdev_max_backlog
```

**Kriteria verifikasi:**

Output menampilkan:

```text
net.core.netdev_max_backlog = 16384
```

**Catatan:** Perubahan ini bersifat sementara dan perlu dievaluasi sebelum diterapkan secara permanen.

### 5.10 Penjadwalan Ulang Cron Pembersihan Backup

**Tujuan:** Mengurangi kemungkinan penumpukan aktivitas I/O akibat pekerjaan pembersihan backup yang berjalan bersamaan.

```bash
# Memeriksa cron job saat ini
crontab -l

# Membuka konfigurasi cron
crontab -e
```

Contoh penjadwalan dengan jeda lima menit:

```bash
# Pembersihan backup pertama
0 3 * * * find <BACKUP_DIR_1> -type f -mtime +5 -delete

# Pembersihan backup kedua
5 3 * * * find <BACKUP_DIR_2> -type f -mtime +5 -delete

# Pembersihan backup ketiga
10 3 * * * find <BACKUP_DIR_3> -type f -mtime +2 -delete

# Pembersihan backup keempat
15 3 * * * find <BACKUP_DIR_4> -mindepth 1 -type d -mtime +10 -exec rm -rf {} +
```

Verifikasi:

```bash
# Memastikan jadwal cron sudah sesuai
crontab -l
```

**Catatan keamanan:**

- Pastikan direktori backup benar.
- Pastikan kebijakan retensi sesuai.
- Lakukan pengujian sebelum penghapusan.
- Pastikan tidak ada proses backup yang masih menggunakan file.
- Perubahan harus mendapatkan persetujuan administrator.

### 5.11 Pemeriksaan Zona Waktu UTC dan WIB

**Tujuan:** Memastikan waktu pada log server sesuai dengan waktu kejadian.

```bash
# Memeriksa zona waktu server
timedatectl

# Alternatif jika timedatectl tidak tersedia
date +"%Z %z"

# Memeriksa konfigurasi timezone
cat /etc/timezone

# Memeriksa symbolic link timezone
ls -l /etc/localtime

# Memeriksa sinkronisasi waktu
timedatectl status
```

Konversi waktu:

| WIB | UTC |
|---|---|
| 08:00 | 01:00 |
| 09:00 | 02:00 |
| 12:00 | 05:00 |
| 15:00 | 08:00 |
| 20:00 | 13:00 |

Rumus:
- WIB ke UTC = WIB - 7 jam.
- UTC ke WIB = UTC + 7 jam.

```bash
# Menampilkan waktu WIB tanpa mengubah timezone sistem
TZ=Asia/Jakarta date
```

**Kriteria verifikasi:**

- Zona waktu server diketahui.
- NTP aktif dan tersinkronisasi.
- Waktu log sudah disesuaikan dengan waktu kejadian.

**Rekomendasi:** Pertahankan UTC pada server produksi jika sudah menjadi standar infrastruktur.

### 5.12 Membersihkan Job Manual pada Shell

**Tujuan:** Menghentikan proses manual yang tidak diperlukan pada sesi terminal.

```bash
# Melihat seluruh job pada sesi terminal
jobs -l

# Menghentikan job nomor 1
kill %1

# Menghentikan job nomor 2
kill %2

# Memeriksa proses berdasarkan nama
ps aux | grep -E "mysql|mtr|watch"
```

Jika diperlukan:

```bash
# Menghentikan proses berdasarkan PID
kill <PID>
```

**Kriteria verifikasi:**

- Tidak ada job manual yang menggantung.
- Tidak ada proses pemeriksaan yang tidak diperlukan.
- Service utama tetap berjalan.

**Catatan:** Jangan menghentikan service monitoring utama ketika hanya ingin membersihkan job manual.

---

## 6. RINGKASAN CHECKLIST INVESTIGASI

| No. | Pemeriksaan | Status |
|---|---|---|
| 1 | Identifikasi hostname dan IP | [ ] |
| 2 | Pemeriksaan CPU dan load average | [ ] |
| 3 | Pemeriksaan RAM dan swap | [ ] |
| 4 | Pemeriksaan cron job | [ ] |
| 5 | Pemeriksaan systemd timer | [ ] |
| 6 | Pemeriksaan disk I/O | [ ] |
| 7 | Pemeriksaan query database | [ ] |
| 8 | Pemeriksaan InnoDB | [ ] |
| 9 | Pemeriksaan slow query log | [ ] |
| 10 | Pemeriksaan error log | [ ] |
| 11 | Pemeriksaan backup dan snapshot | [ ] |
| 12 | Pemeriksaan sysstat | [ ] |
| 13 | Pemeriksaan konektivitas database | [ ] |
| 14 | Pemeriksaan network dan packet drop | [ ] |
| 15 | Pemeriksaan kernel networking | [ ] |
| 16 | Evaluasi mitigasi | [ ] |
| 17 | Verifikasi setelah perbaikan | [ ] |

---

## 7. FORMAT LAPORAN HASIL INVESTIGASI

Setelah investigasi selesai, dokumentasikan hasil pemeriksaan menggunakan format berikut.

### 7.1 Informasi Insiden

| Parameter | Keterangan |
|---|---|
| Incident ID | INC-XXXX |
| Tanggal | `<DATE>` |
| Waktu | `<TIME>` |
| Hostname | `<HOSTNAME>` |
| IP Address | `<IP_SERVER>` |
| Jenis Gangguan | Latency |
| Severity | `<SEVERITY>` |
| Status | Open / Monitoring / Resolved |

### 7.2 Hasil Pemeriksaan

| Komponen | Hasil | Status |
|---|---|---|
| CPU | `<RESULT>` | Normal / Abnormal |
| RAM | `<RESULT>` | Normal / Abnormal |
| Disk I/O | `<RESULT>` | Normal / Abnormal |
| Database | `<RESULT>` | Normal / Abnormal |
| Network | `<RESULT>` | Normal / Abnormal |
| Cron Job | `<RESULT>` | Normal / Abnormal |
| Backup | `<RESULT>` | Normal / Abnormal |
| Monitoring | `<RESULT>` | Normal / Abnormal |

### 7.3 Analisis Penyebab

- Gejala: `<DESCRIPTION>`
- Temuan: `<FINDINGS>`
- Root Cause: `<ROOT_CAUSE>`
- Dampak: `<IMPACT>`

Jika penyebab belum diketahui, tuliskan:

"Root cause belum dapat dipastikan berdasarkan bukti pemeriksaan yang tersedia. Investigasi dilanjutkan dengan pemantauan dan pengumpulan data tambahan."

### 7.4 Tindakan Perbaikan

| No. | Tindakan | Hasil |
|---|---|---|
| 1 | `<ACTION>` | `<RESULT>` |
| 2 | `<ACTION>` | `<RESULT>` |
| 3 | `<ACTION>` | `<RESULT>` |

### 7.5 Verifikasi

- Kondisi latency setelah perbaikan: `<RESULT>`
- Kondisi CPU dan RAM: `<RESULT>`
- Kondisi disk I/O: `<RESULT>`
- Kondisi database: `<RESULT>`
- Kondisi network: `<RESULT>`
- Hasil monitoring: `<RESULT>`

---

## 8. KRITERIA PENYELESAIAN INSIDEN

Investigasi dapat dinyatakan selesai apabila:

1. Server yang mengalami gangguan telah diidentifikasi.
2. Pemeriksaan resource telah dilakukan.
3. Aktivitas database telah dianalisis.
4. Aktivitas cron dan backup telah dievaluasi.
5. Kondisi jaringan telah diperiksa.
6. Temuan dan kemungkinan penyebab telah didokumentasikan.
7. Tindakan perbaikan telah diverifikasi.
8. Monitoring setelah perbaikan menunjukkan kondisi stabil.

Apabila root cause belum ditemukan, status insiden tetap Open atau Monitoring.

---

## 9. CATATAN KEAMANAN DAN OPERASIONAL

1. Utamakan perintah pemeriksaan yang bersifat read-only sebelum melakukan perubahan.
2. Jangan menghapus file backup tanpa verifikasi.
3. Jangan mengubah konfigurasi jaringan tanpa persetujuan administrator.
4. Jangan menghentikan service produksi tanpa analisis dampak.
5. Jangan membagikan password, token, private key, atau credential database.
6. Samarkan IP address, hostname, username, domain, dan informasi internal saat membuat dokumentasi eksternal.
7. Simpan bukti pemeriksaan sebelum dan sesudah tindakan perbaikan.
8. Jangan menyimpulkan root cause hanya berdasarkan satu indikator.
9. Pastikan setiap perubahan konfigurasi didokumentasikan.

---

## 10. PENUTUP

SOP ini digunakan sebagai pedoman standar dalam melakukan investigasi dan penanganan lonjakan latency pada server Linux.

Pelaksanaan prosedur harus dilakukan secara sistematis, berdasarkan hasil pemeriksaan aktual, serta memperhatikan keamanan dan ketersediaan layanan produksi.

Setiap hasil investigasi harus didokumentasikan agar dapat digunakan sebagai referensi troubleshooting dan evaluasi infrastruktur di masa mendatang.

**END OF DOCUMENT**
