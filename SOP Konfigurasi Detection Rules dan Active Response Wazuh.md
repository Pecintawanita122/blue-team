# SOP: Konfigurasi Detection Rules dan Active Response Wazuh

**Mitigasi DDoS/HTTP Flood, SSH Brute Force, dan Malware pada Linux
Server**

  Atribut        Keterangan
  -------------- ---------------------------------------------------
  Nama dokumen   SOP Active Response & Detection Rules
  Platform       Wazuh SIEM / Wazuh Agent
  Lingkungan     Ubuntu/Debian Linux, Nginx/Apache, Linux Firewall
  Ancaman        DDoS/HTTP Flood, SSH Brute Force, Malware
  Status         Draft implementasi --- wajib diuji di staging
  Versi          1.0
  Tanggal        29 Desember 2026

> **Penting:** Dokumen ini merupakan template operasional. Sesuaikan
> seluruh rule, decoder, field, threshold, lokasi log, firewall, dan
> Active Response dengan versi Wazuh serta arsitektur aktual. Uji di
> lingkungan staging sebelum produksi.

## Daftar Isi

1.  [Tujuan](#1-tujuan)
2.  [Ruang Lingkup](#2-ruang-lingkup)
3.  [Arsitektur dan Alur Kerja](#3-arsitektur-dan-alur-kerja)
4.  [Prasyarat](#4-prasyarat)
5.  [Backup Konfigurasi](#5-backup-konfigurasi)
6.  [Detection Rules](#6-detection-rules)
    -   [SSH Brute Force](#61-detection-rule--ssh-brute-force)
    -   [HTTP Flood](#62-detection-rule--http-flood)
    -   [FIM dan Perubahan
        File](#63-detection-rule--fim-dan-perubahan-file)
7.  [Pengumpulan Log pada Agent](#7-pengumpulan-log-pada-agent)
8.  [File Integrity Monitoring](#8-file-integrity-monitoring-fim)
9.  [Mitigasi HTTP Flood dengan
    Nginx](#9-mitigasi-http-flood-dengan-nginx)
10. [Konfigurasi Active Response](#10-konfigurasi-active-response)
11. [Pemindaian Malware dengan
    ClamAV](#11-pemindaian-malware-dengan-clamav)
12. [Validasi dan Aktivasi](#12-validasi-dan-aktivasi)
13. [Pengujian](#13-pengujian-detection-dan-active-response)
14. [Monitoring dan Verifikasi](#14-monitoring-dan-verifikasi)
15. [Prosedur Incident Response](#15-prosedur-incident-response)
16. [Rollback dan Recovery](#16-rollback-dan-recovery)
17. [Kriteria Keberhasilan](#17-kriteria-keberhasilan)
18. [Struktur Repository](#18-struktur-repository)
19. [Referensi](#19-referensi)

## 1. Tujuan

1.  Mendeteksi aktivitas DDoS atau indikasi DoS terhadap layanan.
2.  Mendeteksi percobaan login berulang yang mengindikasikan brute
    force.
3.  Mendeteksi indikasi malware dan perubahan file mencurigakan.
4.  Mengotomatisasi respons keamanan berdasarkan alert yang tervalidasi.
5.  Mengurangi dampak insiden melalui pemblokiran IP sementara, rate
    limiting, dan karantina file.
6.  Menyediakan log dan bukti untuk investigasi keamanan.

## 2. Ruang Lingkup

SOP mencakup:

-   Wazuh Manager.
-   Wazuh Agent pada Linux Server.
-   Custom Detection Rules.
-   Wazuh Active Response.
-   Linux Firewall (UFW/iptables, sesuai sistem).
-   Log autentikasi SSH.
-   Access log dan error log Nginx/Apache.
-   File Integrity Monitoring (FIM).
-   ClamAV untuk pemindaian malware.

### Peran dan tanggung jawab

  -----------------------------------------------------------------------
  Peran                               Tanggung jawab
  ----------------------------------- -----------------------------------
  Administrator Sistem                Backup, perubahan konfigurasi,
                                      firewall, validasi layanan, dan
                                      rollback

  Security Analyst                    Triase alert, validasi indikator,
                                      klasifikasi insiden, dan
                                      dokumentasi

  Pemilik Layanan                     Menyetujui tindakan yang berpotensi
                                      mengganggu layanan
  -----------------------------------------------------------------------

## 3. Arsitektur dan Alur Kerja

1.  Wazuh Agent mengumpulkan log dan event FIM dari endpoint.
2.  Wazuh Manager menerima dan menganalisis event menggunakan decoder
    dan rules.
3.  Detection Rules mengidentifikasi pola aktivitas mencurigakan.
4.  Wazuh menghasilkan alert sesuai rule yang cocok.
5.  Active Response menjalankan tindakan pada lokasi yang dikonfigurasi.
6.  Administrator/Security Analyst memverifikasi tindakan dan melakukan
    investigasi.

**Catatan:** Wazuh berbasis log tidak menggantikan perlindungan DDoS di
sisi upstream. DDoS volumetrik memerlukan proteksi provider,
CDN/scrubbing, firewall perimeter, atau layanan proteksi DDoS.

## 4. Prasyarat

  Komponen               Persyaratan
  ---------------------- --------------------------------------------
  Wazuh Manager          Terpasang dan aktif
  Wazuh Agent            Terhubung ke Manager
  Firewall               UFW atau iptables, sesuai sistem
  SSH                    Log autentikasi tersedia
  Web Server             Nginx atau Apache
  FIM                    Syscheck aktif
  Antivirus              ClamAV (untuk contoh pemindaian)
  Hak akses              Root/sudo
  Lingkungan pengujian   Staging atau lab yang mendapat persetujuan

### 4.1 Verifikasi Wazuh Manager

``` bash
# Periksa status Wazuh Manager
sudo systemctl status wazuh-manager

# Periksa informasi versi/status Wazuh
sudo /var/ossec/bin/wazuh-control info

# Periksa log Manager
sudo tail -n 50 /var/ossec/logs/ossec.log
```

### 4.2 Verifikasi Wazuh Agent

Jalankan pada endpoint Linux:

``` bash
# Periksa status Wazuh Agent
sudo systemctl status wazuh-agent

# Periksa log Agent
sudo tail -n 50 /var/ossec/logs/ossec.log

# Pastikan file log yang akan dipantau tersedia
sudo ls -l /var/log/auth.log
sudo ls -l /var/log/nginx/access.log
sudo ls -l /var/log/apache2/access.log
```

Lokasi log bergantung pada distribusi dan web server. Jangan menambahkan
path yang tidak tersedia.

## 5. Backup Konfigurasi

Lakukan backup sebelum mengubah konfigurasi.

### 5.1 Backup pada Wazuh Manager

``` bash
# Backup konfigurasi utama Manager
sudo cp -a /var/ossec/etc/ossec.conf \
  /var/ossec/etc/ossec.conf.backup.$(date +%F-%H%M%S)

# Backup custom rules
sudo cp -a /var/ossec/etc/rules/local_rules.xml \
  /var/ossec/etc/rules/local_rules.xml.backup.$(date +%F-%H%M%S)
```

### 5.2 Backup pada Wazuh Agent

``` bash
# Backup konfigurasi Agent sebelum perubahan
sudo cp -a /var/ossec/etc/ossec.conf \
  /var/ossec/etc/ossec.conf.backup.$(date +%F-%H%M%S)
```

## 6. Detection Rules

Custom rules umumnya ditempatkan pada Wazuh Manager:

``` text
/var/ossec/etc/rules/local_rules.xml
```

Gunakan ID custom yang belum digunakan. Verifikasi parent SID, grup,
decoder, dan nama field menggunakan event aktual serta `wazuh-logtest`.

### 6.1 Detection Rule --- SSH Brute Force

**Tujuan:** Mendeteksi kegagalan autentikasi SSH berulang dari alamat IP
sumber yang sama.

Contoh parameter awal:

  Parameter                                   Nilai contoh
  ------------------ -------------------------------------
  Jumlah kegagalan                                       8
  Timeframe                                      120 detik
  Severity                                        Level 10
  Respons              Block IP sementara setelah validasi

Contoh rule:

``` xml
<group name="local,ssh,bruteforce,">
  <rule id="100100" level="10" frequency="8" timeframe="120">
    <!-- Parent SID harus diverifikasi pada ruleset Wazuh setempat -->
    <if_matched_sid>5710</if_matched_sid>

    <!-- Mengelompokkan event berdasarkan IP sumber -->
    <same_source_ip />

    <description>
      Possible SSH brute force: repeated authentication failures
      from the same source within the configured timeframe.
    </description>

    <mitre>
      <id>T1110</id>
    </mitre>

    <group>authentication_failed,brute_force,</group>
  </rule>
</group>
```

Keterangan:

-   `id`: ID unik custom rule.
-   `level`: Severity alert.
-   `frequency`: Jumlah event yang menjadi pemicu.
-   `timeframe`: Jangka waktu penghitungan dalam detik.
-   `if_matched_sid`: Mengacu pada rule bawaan yang telah cocok.
-   `same_source_ip`: Mengelompokkan event berdasarkan alamat IP sumber.
-   `T1110`: MITRE ATT&CK Brute Force.

> **Perhatian:** SID `5710` adalah contoh yang harus diverifikasi pada
> versi ruleset dan log aktual. Jangan menganggap SID tersebut
> universal. Gunakan `wazuh-logtest` untuk memastikan event autentikasi
> dipetakan ke parent rule yang tepat.

### 6.2 Detection Rule --- HTTP Flood

**Tujuan:** Mengidentifikasi volume HTTP request yang tidak normal dari
satu alamat IP.

Contoh parameter awal:

  Parameter                   Nilai contoh
  -------------- -------------------------
  Jumlah event                         100
  Timeframe                       10 detik
  Severity                        Level 12
  Respons awal     Alert dan rate limiting

Contoh rule konseptual:

``` xml
<group name="local,web,ddos,">
  <rule id="100200" level="12" frequency="100" timeframe="10">
    <!-- Event harus benar-benar masuk ke grup web -->
    <if_group>web</if_group>

    <!-- Korelasi berdasarkan IP sumber -->
    <same_source_ip />

    <description>
      Possible HTTP flood: high request rate from one source.
    </description>

    <mitre>
      <id>T1498</id>
    </mitre>

    <group>ddos,http_flood,</group>
  </rule>
</group>
```

**Prasyarat rule:**

-   Access log diterima oleh Wazuh.
-   Decoder memetakan event sebagai event web.
-   Event masuk ke grup `web`.
-   Field alamat IP sumber tersedia dan dapat dikorelasikan.
-   Pengujian dengan `wazuh-logtest` menghasilkan rule yang diharapkan.

> **Catatan:** Rule berbasis access log tidak mendeteksi seluruh jenis
> DDoS, khususnya serangan volumetrik pada layer jaringan. Threshold 100
> event/10 detik hanya contoh awal, bukan standar universal. Tentukan
> baseline berdasarkan trafik normal dan karakteristik aplikasi.

### 6.3 Detection Rule --- FIM dan Perubahan File

**Tujuan:** Menghasilkan alert ketika file yang dipantau mengalami
perubahan.

``` xml
<group name="local,malware,fim,">
  <rule id="100300" level="10">
    <!-- Mengacu pada event File Integrity Monitoring -->
    <if_group>syscheck</if_group>

    <description>
      FIM alert: monitored file was changed, added, or deleted.
    </description>

    <group>file_integrity,</group>
  </rule>
</group>
```

Rule tersebut mendeteksi perubahan integritas file, bukan memastikan
file adalah malware. Analisis lanjutan perlu memeriksa:

-   Path file.
-   Hash SHA-256.
-   Waktu perubahan.
-   Pemilik dan permission.
-   Proses atau aktivitas yang berkaitan.
-   Hasil antivirus atau YARA.

## 7. Pengumpulan Log pada Agent

Edit konfigurasi Agent:

``` bash
sudo nano /var/ossec/etc/ossec.conf
```

Tambahkan konfigurasi di dalam elemen `<ossec_config>`.

### 7.1 Monitoring SSH Authentication

Untuk Ubuntu/Debian yang menggunakan `auth.log`:

``` xml
<!-- Monitoring log autentikasi SSH dan sistem -->
<localfile>
  <log_format>syslog</log_format>
  <location>/var/log/auth.log</location>
</localfile>
```

### 7.2 Monitoring Nginx

``` xml
<!-- Monitoring Nginx access log -->
<localfile>
  <log_format>syslog</log_format>
  <location>/var/log/nginx/access.log</location>
</localfile>

<!-- Monitoring Nginx error log -->
<localfile>
  <log_format>syslog</log_format>
  <location>/var/log/nginx/error.log</location>
</localfile>
```

### 7.3 Monitoring Apache

Gunakan jika server menjalankan Apache dan path berikut tersedia:

``` xml
<!-- Monitoring Apache access log -->
<localfile>
  <log_format>syslog</log_format>
  <location>/var/log/apache2/access.log</location>
</localfile>

<!-- Monitoring Apache error log -->
<localfile>
  <log_format>syslog</log_format>
  <location>/var/log/apache2/error.log</location>
</localfile>
```

**Catatan:** Pilih Nginx atau Apache sesuai layanan yang digunakan.
Format `syslog` tidak otomatis menjamin semua field access log HTTP
berhasil didekode. Verifikasi decoder dan field aktual.

## 8. File Integrity Monitoring (FIM)

FIM digunakan untuk memantau perubahan pada direktori penting.

Edit konfigurasi Agent:

``` bash
sudo nano /var/ossec/etc/ossec.conf
```

Gabungkan pengaturan berikut ke blok `<syscheck>` yang sudah ada:

``` xml
<syscheck>
  <!-- Pemeriksaan berkala setiap 12 jam -->
  <frequency>43200</frequency>

  <!-- Pantau direktori konfigurasi sistem -->
  <directories check_all="yes" realtime="yes">/etc</directories>

  <!-- Pantau binary sistem -->
  <directories check_all="yes" realtime="yes">/usr/bin</directories>
  <directories check_all="yes" realtime="yes">/usr/sbin</directories>

  <!-- Pantau file aplikasi web -->
  <directories check_all="yes" realtime="yes">/var/www</directories>

  <!-- Pantau direktori temporary -->
  <directories check_all="yes" realtime="yes">/tmp</directories>
</syscheck>
```

Keterangan:

  Direktori     Tujuan pemantauan
  ------------- ---------------------------------------------
  `/etc`        Konfigurasi sistem
  `/usr/bin`    Binary aplikasi
  `/usr/sbin`   Binary administrasi
  `/var/www`    File aplikasi web
  `/tmp`        File sementara yang berpotensi mencurigakan

Direktori dengan perubahan tinggi dapat menghasilkan banyak event.
Sesuaikan cakupan FIM dan pengecualian berdasarkan kebutuhan.

Restart Agent setelah konfigurasi divalidasi:

``` bash
sudo systemctl restart wazuh-agent
sudo systemctl status wazuh-agent
```

## 9. Mitigasi HTTP Flood dengan Nginx

Gunakan rate limiting pada reverse proxy/web server untuk mengendalikan
request berlebihan.

Contoh konfigurasi di dalam konteks `http` Nginx:

``` nginx
http {
    # Membuat zona pembatasan berdasarkan alamat IP
    limit_req_zone $binary_remote_addr
        zone=ddos_limit:10m rate=10r/s;

    server {
        listen 80;

        location / {
            # Rate limit 10 request per detik
            # Burst 20 memberikan toleransi lonjakan sesaat
            limit_req zone=ddos_limit burst=20 nodelay;

            proxy_pass http://127.0.0.1:8080;
        }
    }
}
```

Validasi dan reload:

``` bash
# Validasi sintaks konfigurasi
sudo nginx -t

# Terapkan konfigurasi jika valid
sudo systemctl reload nginx
```

> Jika server berada di belakang CDN, load balancer, atau reverse proxy,
> pastikan alamat IP klien diperoleh melalui konfigurasi trusted proxy
> yang benar. Jangan mempercayai header `X-Forwarded-For` dari sumber
> yang tidak tepercaya.

Rate limiting membantu mengendalikan HTTP request, tetapi tidak
menggantikan proteksi DDoS volumetrik di upstream/provider.

## 10. Konfigurasi Active Response

Active Response menjalankan tindakan ketika alert yang memenuhi kriteria
diterima.

### 10.1 Firewall Drop untuk SSH Brute Force

Pada Wazuh Manager, edit:

``` bash
sudo nano /var/ossec/etc/ossec.conf
```

Tambahkan konfigurasi berikut di dalam elemen `<ossec_config>`:

``` xml
<!-- Definisi command firewall-drop -->
<command>
  <name>firewall-drop</name>
  <executable>firewall-drop</executable>
  <timeout_allowed>yes</timeout_allowed>
</command>

<!-- Active Response untuk SSH brute force -->
<active-response>
  <disabled>no</disabled>

  <command>firewall-drop</command>

  <!-- Jalankan pada Agent yang menghasilkan alert -->
  <location>defined-agent</location>

  <!-- Rule ID pemicu -->
  <rules_id>100100</rules_id>

  <!-- Durasi pemblokiran 10 menit -->
  <timeout>600</timeout>
</active-response>
```

Keterangan:

-   `firewall-drop`: Script pemblokiran IP yang
    disediakan/diintegrasikan pada instalasi Wazuh yang sesuai.
-   `timeout_allowed`: Mengizinkan penggunaan timeout.
-   `location`: Menentukan lokasi eksekusi respons.
-   `rules_id`: Rule yang memicu Active Response.
-   `timeout`: Durasi pemblokiran dalam detik.

**Sebelum aktivasi:**

1.  Pastikan executable `firewall-drop` tersedia.
2.  Verifikasi kompatibilitas dengan firewall endpoint.
3.  Pastikan Agent memiliki izin yang diperlukan.
4.  Uji block dan unblock pada staging.
5.  Pastikan IP administrator, gateway, CDN, dan proxy tidak ikut
    terblokir.

### 10.2 Active Response untuk HTTP Flood

Untuk HTTP Flood, utamakan rate limiting pada Nginx/CDN/WAF. Pemblokiran
IP otomatis hanya dilakukan setelah alamat IP klien tervalidasi.

Contoh konfigurasi opsional yang sengaja dinonaktifkan:

``` xml
<!-- Aktifkan hanya setelah validasi dan persetujuan -->
<active-response>
  <disabled>yes</disabled>
  <command>firewall-drop</command>
  <location>defined-agent</location>
  <rules_id>100200</rules_id>
  <timeout>300</timeout>
</active-response>
```

Pastikan event berasal dari IP klien asli, bukan IP reverse proxy/CDN.
Pertimbangkan NAT bersama, crawler sah, dan lonjakan trafik bisnis
sebelum melakukan pemblokiran.

### 10.3 Respons Malware --- Karantina File

Alur respons yang disarankan:

1.  Deteksi melalui antivirus, YARA, atau indikator kompromi.
2.  Wazuh menghasilkan alert.
3.  Security Analyst memverifikasi hasil deteksi.
4.  File dikarantina setelah persetujuan sesuai kebijakan.
5.  Bukti investigasi dicatat.
6.  Lakukan eradikasi dan recovery sesuai prosedur insiden.

Jangan mengarantina file hanya karena FIM mendeteksi perubahan.

## 11. Pemindaian Malware dengan ClamAV

### 11.1 Instalasi ClamAV

``` bash
# Update repository
sudo apt update

# Instal ClamAV dan daemon
sudo apt install clamav clamav-daemon -y

# Perbarui database signature
sudo freshclam

# Periksa versi ClamAV
clamscan --version
```

Jika layanan `clamav-freshclam` sedang berjalan dan mengunci database,
ikuti prosedur pembaruan database sesuai dokumentasi dan status service
pada distribusi yang digunakan.

### 11.2 Pemindaian Direktori

``` bash
# Scan direktori aplikasi web
sudo clamscan -r -i /var/www

# Scan direktori temporary
sudo clamscan -r -i /tmp

# Scan direktori home
sudo clamscan -r -i /home
```

Keterangan:

-   `-r`: Scan secara rekursif.
-   `-i`: Hanya tampilkan file yang terdeteksi terinfeksi.

### 11.3 Membuat Direktori Karantina

``` bash
# Membuat direktori karantina dengan akses terbatas
sudo install -d -o root -g root -m 0700 /var/quarantine

# Setelah file diverifikasi oleh analis, pindahkan file
sudo mv -- /path/to/confirmed-suspicious-file \
  /var/quarantine/confirmed-suspicious-file

# Periksa isi direktori karantina
sudo ls -lah /var/quarantine
```

Catat path asal, waktu, pemilik, permission, hash SHA-256, hasil
antivirus, dan petugas yang melakukan tindakan. Jangan memindahkan file
sistem penting tanpa memahami dampaknya terhadap layanan.

Untuk pengujian antivirus, gunakan file uji EICAR dari sumber resmi di
lingkungan lab, bukan malware aktif.

## 12. Validasi dan Aktivasi

### 12.1 Validasi Rules pada Manager

``` bash
# Uji konfigurasi analysisd/rules
sudo /var/ossec/bin/wazuh-analysisd -t

# Uji sampel log secara interaktif
sudo /var/ossec/bin/wazuh-logtest
```

Masukkan sampel log yang representatif dan periksa:

-   Decoder yang digunakan.
-   Field yang berhasil diekstrak.
-   Parent rule yang cocok.
-   Custom rule yang dihasilkan.
-   Severity dan deskripsi alert.

### 12.2 Restart Manager

Jika validasi berhasil:

``` bash
sudo systemctl restart wazuh-manager
sudo systemctl status wazuh-manager
```

### 12.3 Restart Agent

Setelah mengubah konfigurasi Agent:

``` bash
sudo systemctl restart wazuh-agent
sudo systemctl status wazuh-agent
```

Jangan mengaktifkan Active Response hanya karena XML berhasil
divalidasi. Pastikan alur deteksi dan tindakan sudah diuji.

## 13. Pengujian Detection dan Active Response

**Seluruh pengujian dilakukan pada lab/staging yang mendapat
persetujuan. Jangan menguji beban atau simulasi serangan terhadap sistem
pihak ketiga.**

### 13.1 Pengujian SSH Brute Force

Lakukan percobaan autentikasi gagal secara manual pada server staging:

``` bash
# Gunakan akun pengujian yang tidak valid pada server staging
ssh invaliduser@IP_SERVER_STAGING
```

Kriteria keberhasilan:

-   Log authentication failure tercatat.
-   Wazuh menerima event.
-   Decoder memetakan event dengan benar.
-   Rule `100100` aktif setelah threshold terpenuhi.
-   IP sumber yang benar teridentifikasi.
-   Active Response memblokir IP sementara.
-   Akses dapat pulih setelah timeout.

### 13.2 Pengujian HTTP Rate Limiting

Gunakan pengujian request terbatas pada staging:

``` bash
# Mengirim request terbatas untuk menguji rate limiting
for i in $(seq 1 30); do
    curl -s -o /dev/null http://IP_SERVER_STAGING/
done
```

Kriteria keberhasilan:

-   Access log mencatat request.
-   Nginx menerapkan rate limiting.
-   Wazuh menerima event access log.
-   Rule HTTP Flood menghasilkan alert sesuai decoder dan threshold.
-   Tidak ada pemblokiran terhadap IP pengguna sah.

Pengujian ini memeriksa fungsi rate limiting, bukan menguji ketahanan
terhadap DDoS volumetrik.

### 13.3 Pengujian Malware

Gunakan file uji EICAR dari sumber resmi EICAR/antivirus.

Kriteria keberhasilan:

-   ClamAV mendeteksi file uji.
-   Alert antivirus tercatat.
-   Security Analyst menerima notifikasi.
-   File uji dikarantina sesuai prosedur.
-   Bukti deteksi dan karantina tersimpan.

## 14. Monitoring dan Verifikasi

### 14.1 Pemeriksaan Status Service

``` bash
# Status Wazuh Manager
sudo systemctl status wazuh-manager

# Status Wazuh Agent
sudo systemctl status wazuh-agent
```

### 14.2 Monitoring Alert

``` bash
# Melihat alert secara real-time pada Manager
sudo tail -f /var/ossec/logs/alerts/alerts.json
```

Mencari alert berdasarkan custom rule ID:

``` bash
# Alert brute force
sudo grep '"id":"100100"' \
  /var/ossec/logs/alerts/alerts.json

# Alert HTTP Flood
sudo grep '"id":"100200"' \
  /var/ossec/logs/alerts/alerts.json

# Alert FIM
sudo grep '"id":"100300"' \
  /var/ossec/logs/alerts/alerts.json
```

### 14.3 Pemeriksaan Firewall dan Active Response

``` bash
# Status UFW
sudo ufw status verbose

# Daftar aturan iptables
sudo iptables -L -n -v

# Periksa log Active Response jika tersedia
sudo tail -n 100 /var/ossec/logs/active-responses.log
```

Lokasi dan format log Active Response dapat berbeda berdasarkan versi
dan konfigurasi Wazuh.

  Komponen          Pemeriksaan
  ----------------- -------------------------------
  Wazuh Manager     Service aktif
  Wazuh Agent       Agent terhubung
  Detection Rules   Alert sesuai threshold
  Active Response   Block/unblock berhasil
  Firewall          Aturan pemblokiran tercatat
  FIM               Perubahan file terdeteksi
  ClamAV            Database signature diperbarui
  Nginx             Rate limiting aktif

## 15. Prosedur Incident Response

  -----------------------------------------------------------------------
  Tahapan                 Tindakan                Bukti yang dicatat
  ----------------------- ----------------------- -----------------------
  Detection               Terima alert Wazuh dan  Alert ID, rule ID,
                          identifikasi endpoint   timestamp, agent

  Analysis                Validasi log, source    Event mentah, decoder,
                          IP, pola, hash, dan     field, IOC
                          konteks                 

  Classification          Tentukan kategori,      Klasifikasi dan alasan
                          severity, cakupan, dan  
                          dampak                  

  Containment             Rate limit, block       Perintah, waktu,
                          terukur, atau isolasi   petugas, hasil
                          sesuai persetujuan      

  Eradication             Hilangkan penyebab      Hash, artefak,
                          kompromi setelah bukti  perubahan
                          diamankan               

  Recovery                Pulihkan layanan dan    Hasil uji layanan
                          verifikasi integritas   

  Lessons Learned         Evaluasi threshold,     Laporan akhir dan
                          rule, playbook, dan     tindakan lanjut
                          kontrol                 
  -----------------------------------------------------------------------

## 16. Rollback dan Recovery

Jika konfigurasi menyebabkan gangguan layanan atau false positive:

1.  Identifikasi rule atau Active Response yang bermasalah.
2.  Nonaktifkan sementara respons otomatis yang menyebabkan gangguan.
3.  Identifikasi IP/endpoint yang terdampak.
4.  Pulihkan konfigurasi dari backup yang benar.
5.  Validasi konfigurasi sebelum restart.
6.  Periksa firewall secara spesifik; jangan menghapus seluruh ruleset
    firewall.
7.  Dokumentasikan penyebab, dampak, tindakan rollback, dan hasil
    verifikasi.

Contoh pemulihan custom rules:

``` bash
# Ganti nama backup dengan file backup yang benar
sudo cp -a \
  /var/ossec/etc/rules/local_rules.xml.backup.YYYY-MM-DD-HHMMSS \
  /var/ossec/etc/rules/local_rules.xml

# Validasi rules
sudo /var/ossec/bin/wazuh-analysisd -t

# Restart Manager jika valid
sudo systemctl restart wazuh-manager
```

## 17. Kriteria Keberhasilan

  ------------------------------------------------------------------------
                           No. Pengujian             Hasil yang diharapkan
  ---------------------------- --------------------- ---------------------
                             1 SSH gagal berulang    Alert brute force
                                                     sesuai threshold

                             2 Active Response SSH   Block sementara dan
                                                     timeout/unblock
                                                     berhasil

                             3 HTTP request berulang Log diterima dan rate
                                                     limiting bekerja

                             4 HTTP detection        Alert sesuai decoder,
                                                     threshold, dan
                                                     baseline

                             5 File dimodifikasi     FIM menghasilkan
                                                     event yang dapat
                                                     ditelusuri

                             6 File uji EICAR        Antivirus mendeteksi
                                                     dan prosedur
                                                     karantina
                                                     terverifikasi

                             7 Rollback              Konfigurasi pulih dan
                                                     layanan normal
  ------------------------------------------------------------------------

## 18. Struktur Repository GitHub

Contoh struktur repository:

``` text
wazuh-threat-detection-response/
├── README.md
├── docs/
│   ├── SOP-Active-Response.md
│   ├── SOP-Incident-Response.md
│   └── SOP-Detection-Engineering.md
├── rules/
│   ├── local_rules.xml
│   ├── brute-force.xml
│   ├── ddos-detection.xml
│   └── fim-detection.xml
├── active-response/
│   ├── firewall-drop-config.xml
│   └── quarantine-procedure.md
├── configuration/
│   ├── wazuh-agent.xml
│   └── nginx-rate-limit.conf
├── testing/
│   ├── brute-force-test.md
│   ├── http-flood-test.md
│   └── eicar-test.md
└── reports/
    ├── incident-report-template.md
    └── detection-test-results.md
```

## 19. Referensi

1.  [Wazuh --- Custom
    Rules](https://documentation.wazuh.com/current/user-manual/ruleset/rules/custom.html)
2.  [Wazuh --- Active
    Response](https://documentation.wazuh.com/current/user-manual/capabilities/active-response/index.html)
3.  [Wazuh --- File Integrity
    Monitoring](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/index.html)
4.  [Wazuh --- Localfile
    Configuration](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/localfile.html)
5.  [Nginx --- Request Limiting
    Module](https://nginx.org/en/docs/http/ngx_http_limit_req_module.html)
6.  [ClamAV Documentation](https://docs.clamav.net/)
7.  [MITRE ATT&CK --- Brute Force
    (T1110)](https://attack.mitre.org/techniques/T1110/)
8.  [MITRE ATT&CK --- Network Denial of Service
    (T1498)](https://attack.mitre.org/techniques/T1498/)

------------------------------------------------------------------------

## Catatan Implementasi

Terapkan konfigurasi secara bertahap:

1.  **Detection Only:** kumpulkan event dan pastikan rule menghasilkan
    alert yang benar.
2.  **Alert & Manual Response:** Security Analyst memvalidasi alert
    sebelum tindakan.
3.  **Automated Active Response:** aktifkan respons otomatis setelah
    false positive, source IP, timeout, dan rollback diuji.

Threshold, decoder, parent SID, field IP sumber, serta mekanisme
firewall harus divalidasi pada lingkungan aktual. Keberhasilan validasi
XML saja tidak menjamin deteksi maupun Active Response berjalan benar.
