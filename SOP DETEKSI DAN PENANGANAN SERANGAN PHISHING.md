Berikut SOP **Deteksi dan Penanganan Serangan Phishing (Phishing Detection and Incident Response)** yang disusun dengan format dokumentasi operasional keamanan informasi. SOP ini dapat digunakan sebagai dokumentasi tim IT Support, SOC Analyst, Security Operations, maupun sebagai project portofolio Cyber Security di GitHub.

Dokumen mencakup proses identifikasi, analisis email, investigasi URL, containment, eradikasi, recovery, hingga pelaporan insiden.

# **SOP DETEKSI DAN PENANGANAN SERANGAN PHISHING**

**Dokumen SOP Keamanan Informasi**

Kode Dokumen

**SOP-SEC-IR-004**

Kategori

**Security Incident Response**

Versi

**1.0**

Klasifikasi

**Internal**

Status

Draft

## **1. Tujuan**

SOP ini dibuat sebagai pedoman untuk:

1. Mendeteksi aktivitas phishing melalui email, website, pesan instan, dan media komunikasi lainnya.
2. Mengidentifikasi indikator phishing (Indicators of Compromise/IoC).
3. Melakukan analisis terhadap email, URL, domain, dan file mencurigakan.
4. Mencegah pengguna mengakses website berbahaya atau memberikan informasi sensitif.
5. Melakukan containment terhadap akun atau perangkat yang telah terkompromi.
6. Melakukan eradikasi dan pemulihan sistem.
7. Mendokumentasikan dan melaporkan insiden keamanan.

## **2. Ruang Lingkup**

SOP berlaku untuk seluruh infrastruktur teknologi informasi organisasi, meliputi:

- Email perusahaan (Microsoft 365, Exchange, Gmail Workspace).
- Endpoint Windows dan Linux.
- Website dan aplikasi perusahaan.
- Active Directory dan sistem autentikasi.
- Firewall, Proxy, DNS, dan Web Gateway.
- SIEM dan Endpoint Detection and Response (EDR).
- Pengguna internal dan administrator sistem.

## **3. Definisi**

| Istilah        | Keterangan                                                    |
| -------------- | ------------------------------------------------------------- |
| Phishing       | Serangan rekayasa sosial untuk memperoleh informasi sensitif. |
| Spear Phishing | Phishing yang ditargetkan kepada individu tertentu.           |
| Whaling        | Phishing yang menargetkan pejabat atau eksekutif.             |
| Smishing       | Phishing melalui SMS atau pesan singkat.                      |
| Vishing        | Phishing melalui panggilan suara.                             |
| IoC            | Indikator yang menunjukkan kemungkinan kompromi keamanan.     |
| SPF            | Mekanisme validasi pengirim email.                            |
| DKIM           | Mekanisme autentikasi tanda tangan digital email.             |
| DMARC          | Kebijakan validasi domain pengirim email.                     |
| SIEM           | Sistem pengumpulan dan analisis log keamanan.                 |
| EDR            | Sistem deteksi dan respons ancaman endpoint.                  |
| BEC            | Business Email Compromise.                                    |

## **4. Peralatan dan Tools**

Tools berikut dapat digunakan dalam proses deteksi dan investigasi.

| Tools                             | Fungsi                                             |
| --------------------------------- | -------------------------------------------------- |
| Microsoft Defender for Office 365 | Deteksi dan investigasi phishing email.            |
| Microsoft Defender for Endpoint   | Deteksi aktivitas berbahaya pada endpoint.         |
| Wazuh                             | Monitoring log dan deteksi aktivitas mencurigakan. |
| Wireshark                         | Analisis lalu lintas jaringan.                     |
| VirusTotal                        | Pemeriksaan reputasi file, URL, dan domain.        |
| URLScan.io                        | Analisis perilaku dan tampilan website.            |
| MXToolbox                         | Pemeriksaan DNS, SPF, DKIM, dan DMARC.             |
| Sysmon                            | Monitoring aktivitas Windows.                      |
| Windows Event Viewer              | Analisis event log Windows.                        |
| Microsoft 365 Defender            | Investigasi email dan aktivitas akun.              |

Catatan: Penggunaan layanan pemeriksaan eksternal harus mengikuti kebijakan kerahasiaan organisasi. Jangan mengunggah email internal, dokumen rahasia, atau file sensitif ke layanan publik tanpa persetujuan.

## **5. Indikator Deteksi Phishing**

### **5.1 Indikator pada Email**

Periksa karakteristik berikut:

- Alamat pengirim tidak sesuai dengan domain resmi perusahaan.
- Nama pengirim menyerupai pihak resmi tetapi domain berbeda.
- Mengandung ancaman pemblokiran akun.
- Meminta perubahan password secara mendesak.
- Meminta informasi username, password, OTP, atau PIN.
- Memiliki attachment yang tidak dikenal.
- Mengandung URL yang mengarah ke website mencurigakan.
- Memiliki kesalahan tata bahasa atau format komunikasi tidak profesional.

### **5.2 Indikator pada URL dan Domain**

Perhatikan:

- Domain menggunakan karakter yang menyerupai domain resmi.
- Menggunakan subdomain yang menyesatkan.
- Domain baru atau memiliki reputasi buruk.
- URL menggunakan layanan pemendek tautan yang tidak dikenal.
- Website meminta kredensial melalui halaman login yang tidak resmi.
- Redirect menuju beberapa domain yang mencurigakan.

Contoh:

| Domain resmi     | Domain mencurigakan         |
| ---------------- | --------------------------- |
| microsoft.com    | microsoft-login-example.com |
| google.com       | google-security-verify.net  |
| perusahaan.co.id | perusahaan-login.xyz        |

### **5.3 Indikator pada Attachment**

File yang perlu diperiksa lebih lanjut:

- `.exe`
- `.scr`
- `.bat`
- `.cmd`
- `.js`
- `.vbs`
- `.ps1`
- `.iso`
- `.img`
- Dokumen Office yang meminta aktivasi macro.
- File arsip ZIP/RAR yang berisi executable mencurigakan.

Ekstensi file saja bukan bukti malware. Lakukan pemeriksaan lebih lanjut sebelum mengambil kesimpulan.

## **6. Prosedur Deteksi Phishing**

### **6.1 Deteksi melalui Email**

1. Pengguna melaporkan email mencurigakan kepada tim IT/SOC.
2. SOC Analyst mencatat informasi email.
3. Periksa alamat pengirim dan domain.
4. Periksa email header.
5. Periksa hasil autentikasi SPF, DKIM, dan DMARC.
6. Identifikasi URL dan attachment.
7. Periksa reputasi URL/domain menggunakan layanan keamanan.
8. Tentukan apakah email termasuk phishing, spam, legitimate, atau masih membutuhkan investigasi.

**Contoh pemeriksaan email header:**

Informasi yang harus diperiksa:

```plaintext
From:
Reply-To:
Return-Path:
Received:
Message-ID:
Authentication-Results:
SPF:
DKIM:
DMARC:
```

Contoh indikator:

```plaintext
Authentication-Results:
spf=fail
dkim=none
dmarc=fail
```

Hasil tersebut merupakan indikator yang perlu diinvestigasi, bukan bukti tunggal bahwa email adalah phishing.

### **6.2 Pemeriksaan URL**

Gunakan tools berikut:

- VirusTotal: [https://www.virustotal.com/](https://www.virustotal.com/?utm_source=chatgpt.com)
- URLScan: [https://urlscan.io/](https://urlscan.io/?utm_source=chatgpt.com)
- Google Safe Browsing: [https://transparencyreport.google.com/safe-browsing/search](https://transparencyreport.google.com/safe-browsing/search?utm_source=chatgpt.com)

Langkah pemeriksaan:

1. Identifikasi URL dari email.
2. Jangan membuka URL secara langsung menggunakan browser utama.
3. Salin URL sebagai teks tanpa mengaksesnya.
4. Periksa reputasi domain dan URL.
5. Periksa hasil analisis redirect.
6. Identifikasi apakah URL mengarah ke halaman login palsu.
7. Dokumentasikan hasil pemeriksaan.

### **6.3 Pemeriksaan Attachment**

Lakukan pemeriksaan menggunakan lingkungan terisolasi (sandbox).

Langkah:

1. Simpan attachment sebagai barang bukti.
2. Catat nama dan ukuran file.
3. Hitung hash SHA256.
4. Periksa reputasi hash melalui VirusTotal jika diizinkan.
5. Lakukan analisis statis.
6. Jika dibutuhkan, lakukan analisis dinamis pada sandbox terisolasi.
7. Catat aktivitas mencurigakan.

Perintah Windows PowerShell:

```powershell
# Menghitung hash SHA256 file
Get-FileHash "C:\Evidence\suspicious_file.exe" -Algorithm SHA256
```

Perintah Linux:

```bash
# Menghitung hash SHA256
sha256sum suspicious_file.exe

# Mengidentifikasi tipe file
file suspicious_file.exe

# Melihat metadata file
stat suspicious_file.exe
```

## **7. Prosedur Penanganan Insiden Phishing**

Penanganan dilakukan melalui enam tahapan utama.

## **Incident Response Lifecycle**

1. **Identification**

   Identifikasi dan validasi indikasi phishing.
2. **Analysis**

   Analisis email, URL, attachment, dan dampak serangan.
3. **Containment**

   Batasi penyebaran serangan dan hentikan akses berbahaya.
4. **Eradication**

   Hapus email, malware, persistence, dan akses ilegal.
5. **Recovery**

   Pulihkan akun, perangkat, dan layanan.
6. **Post-Incident Review**

   Dokumentasikan insiden dan lakukan evaluasi.

### **7.1 Identification**

Tujuan: Memastikan apakah aktivitas yang dilaporkan merupakan serangan phishing.

Tindakan:

1. Terima laporan dari pengguna.
2. Identifikasi waktu penerimaan email.
3. Identifikasi pengirim dan penerima.
4. Identifikasi subject email.
5. Periksa URL dan attachment.
6. Periksa apakah terdapat pengguna lain yang menerima email serupa.
7. Buat tiket insiden keamanan.

Contoh informasi insiden:

```plaintext
Incident ID    : INC-2026-001
Incident Type  : Phishing
Source         : Email
Sender         : suspicious@example.net
Recipient      : user@company.co.id
Subject        : Account Verification Required
Severity       : High
Status         : Investigation
```

### **7.2 Analysis**

Tujuan: Mengetahui metode serangan dan dampak terhadap sistem.

Tindakan:

1. Analisis email header.
2. Periksa reputasi domain.
3. Analisis URL dan redirect.
4. Analisis attachment.
5. Periksa apakah pengguna mengklik URL.
6. Periksa apakah pengguna memasukkan kredensial.
7. Periksa aktivitas login yang tidak biasa.
8. Periksa indikasi malware pada endpoint.
9. Identifikasi kemungkinan kebocoran informasi.

Periksa log autentikasi Microsoft 365 atau Active Directory untuk mengetahui:

- Login dari IP yang tidak dikenal.
- Login dari lokasi yang tidak biasa.
- Percobaan login berulang.
- Login berhasil setelah banyak kegagalan.
- Perubahan password yang tidak diotorisasi.
- Pembuatan inbox forwarding rule mencurigakan.
- Pembuatan OAuth application consent yang tidak dikenal.

### **7.3 Containment**

Tujuan: Menghentikan aktivitas serangan agar tidak berkembang.

**A. Jika email hanya diterima:**

1. Blokir atau karantina email.
2. Cari email serupa pada mailbox pengguna lain.
3. Hapus email phishing dari mailbox berdasarkan kebijakan organisasi.
4. Blokir domain dan URL berbahaya melalui mekanisme keamanan yang tersedia.

**B. Jika pengguna telah mengklik URL:**

1. Identifikasi perangkat pengguna.
2. Periksa riwayat browser dan aktivitas endpoint.
3. Isolasi endpoint jika ditemukan indikasi kompromi atau malware.
4. Blokir domain melalui DNS filtering, proxy, atau firewall.
5. Periksa apakah terdapat aktivitas pengunduhan file.

**C. Jika pengguna telah memasukkan password:**

1. Segera reset password akun.
2. Revoke active sessions dan refresh token.
3. Periksa aktivitas login.
4. Aktifkan atau verifikasi MFA.
5. Periksa perubahan MFA dan metode pemulihan akun.
6. Periksa email forwarding rules.
7. Periksa aktivitas pengiriman email mencurigakan.
8. Periksa aplikasi OAuth yang memperoleh akses tanpa izin.

**D. Jika pengguna memberikan OTP:**

1. Lakukan tindakan pengamanan akun segera.
2. Revoke sesi autentikasi yang masih aktif.
3. Periksa apakah terjadi login tidak sah.
4. Periksa perubahan kredensial dan konfigurasi MFA.
5. Eskalasi ke administrator identitas.

### **7.4 Eradication**

Tujuan: Menghilangkan seluruh komponen serangan.

Tindakan:

1. Hapus email phishing dari mailbox yang terdampak.
2. Hapus malware yang teridentifikasi.
3. Hapus scheduled task atau persistence berbahaya.
4. Hapus inbox forwarding rules tidak sah.
5. Cabut akses OAuth application yang berbahaya.
6. Hapus kredensial yang telah dikompromikan.
7. Blokir indikator kompromi pada perangkat keamanan.
8. Lakukan full scan endpoint menggunakan EDR/antivirus.
9. Pastikan tidak ada aktivitas berbahaya yang tersisa.

### **7.5 Recovery**

Tujuan: Mengembalikan sistem ke kondisi operasional yang aman.

Tindakan:

1. Pastikan endpoint bebas malware.
2. Pastikan akun pengguna telah diamankan.
3. Pastikan password telah diubah.
4. Pastikan MFA berfungsi.
5. Pastikan sesi lama telah dicabut.
6. Pastikan tidak ada forwarding rule mencurigakan.
7. Pastikan akses aplikasi telah diverifikasi.
8. Monitor aktivitas akun selama periode observasi.
9. Dokumentasikan hasil pemulihan.

### **7.6 Post-Incident Review**

Lakukan evaluasi setelah insiden ditangani.

Hal yang perlu dievaluasi:

- Bagaimana serangan berhasil masuk?
- Apakah email security gateway mendeteksi serangan?
- Apakah pengguna mengklik tautan?
- Apakah terdapat kredensial yang dicuri?
- Apakah terdapat kelemahan MFA?
- Apakah proses eskalasi berjalan sesuai prosedur?
- Apa tindakan pencegahan yang perlu diterapkan?

## **8. Active Response dan Rule Detection**

Bagian ini menjelaskan penerapan deteksi menggunakan SIEM Wazuh dan Microsoft Defender.

### **8.1 Deteksi Aktivitas Mencurigakan dengan Wazuh**

Wazuh dapat digunakan untuk mengumpulkan Windows Event Log, Sysmon, dan log keamanan lainnya.

Contoh lokasi konfigurasi:

```bash
# Lokasi konfigurasi Wazuh Manager
sudo nano /var/ossec/etc/ossec.conf
```

Pastikan konfigurasi Windows Event Channel dikumpulkan melalui Wazuh Agent.

Contoh konfigurasi pada Windows Agent:

```xml
<ossec_config>

  <!-- Monitoring Windows Security Event Log -->
  <localfile>
    <location>Security</location>
    <log_format>eventchannel</log_format>
  </localfile>

  <!-- Monitoring Sysmon Event Log -->
  <localfile>
    <location>Microsoft-Windows-Sysmon/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>

</ossec_config>
```

### **8.2 Custom Detection Rule Wazuh**

Buat file:

```bash
# Membuat konfigurasi custom rule
sudo nano /var/ossec/etc/rules/local_rules.xml
```

Contoh rule:

```xml
<group name="phishing,authentication,">

  <!--
    Rule 100100:
    Mendeteksi aktivitas login gagal berulang.
    Event ID 4625 merupakan failed logon pada Windows.
  -->

  <rule id="100100" level="8">
    <if_group>windows</if_group>
    <field name="win.system.eventID">^4625$</field>
    <description>
      Multiple or suspicious Windows failed login activity.
    </description>
    <group>authentication_failed,phishing_related,</group>
  </rule>

  <!--
    Rule 100101:
    Mendeteksi pembuatan proses PowerShell.
    Event ID 1 dari Sysmon adalah Process Create.
  -->

  <rule id="100101" level="7">
    <field name="win.system.eventID">^1$</field>
    <field name="win.eventdata.image" type="pcre2">
      (?i)\\powershell\.exe$
    </field>
    <description>
      PowerShell process creation detected.
      Investigate possible malicious script execution.
    </description>
    <group>sysmon,process_creation,suspicious_activity,</group>
  </rule>

</group>
```

Catatan teknis: Rule tersebut merupakan contoh awal. Sesuaikan field decoder, parent rule, dan struktur event dengan versi Wazuh serta event JSON yang benar-benar diterima. Rule PowerShell tidak otomatis membuktikan phishing.

Validasi konfigurasi:

```bash
# Validasi konfigurasi Wazuh Manager
sudo /var/ossec/bin/wazuh-analysisd -t

# Restart Wazuh Manager jika konfigurasi valid
sudo systemctl restart wazuh-manager

# Periksa status service
sudo systemctl status wazuh-manager

# Monitoring alert
sudo tail -f /var/ossec/logs/alerts/alerts.json
```

### **8.3 Active Response**

Active Response dapat diterapkan untuk tindakan otomatis berdasarkan rule tertentu.

Contoh tindakan yang dapat diintegrasikan:

| Kondisi                        | Active Response                |
| ------------------------------ | ------------------------------ |
| Domain berbahaya terdeteksi    | Blokir melalui DNS/Proxy       |
| IP berbahaya teridentifikasi   | Blokir melalui firewall        |
| Endpoint terindikasi malware   | Isolasi melalui EDR            |
| Akun terkompromi               | Disable atau reset melalui IAM |
| Email phishing teridentifikasi | Quarantine email               |

**Penting:** Jangan mengaktifkan tindakan otomatis hanya berdasarkan satu indikator lemah. Gunakan rule dengan tingkat keyakinan memadai, pengecualian yang teruji, audit log, dan mekanisme persetujuan untuk tindakan yang berisiko mengganggu operasional.

## **9. Klasifikasi Severity**

| Severity | Kondisi                                                     | Prioritas     |
| -------- | ----------------------------------------------------------- | ------------- |
| Critical | Akun administrator terkompromi atau kebocoran data besar    | Segera        |
| High     | Kredensial pengguna dicuri atau malware berhasil dieksekusi | Sangat tinggi |
| Medium   | Pengguna mengklik URL mencurigakan tanpa bukti kompromi     | Tinggi        |
| Low      | Email phishing diterima tetapi belum dibuka atau diakses    | Normal        |

Severity harus dinaikkan berdasarkan bukti dampak aktual dan potensi penyebaran.

## **10. Checklist Penanganan Phishing**

Checklist berikut dapat digunakan SOC Analyst selama investigasi.

**Incident Response Checklist**

0/15 selesai

Menerima laporan phishing dari pengguna

Mencatat informasi email dan pengirim

Memeriksa email header

Memvalidasi SPF, DKIM, dan DMARC

Memeriksa URL dan reputasi domain

Memeriksa attachment dan hash SHA256

Mengidentifikasi pengguna terdampak lainnya

Memeriksa aktivitas login pengguna

Memeriksa kemungkinan kebocoran kredensial

Melakukan containment

Melakukan eradikasi

Melakukan recovery

Memastikan akun dan endpoint aman

Mendokumentasikan bukti dan hasil investigasi

Membuat laporan akhir insiden

Reset checklist

## **11. Format Laporan Insiden Phishing**

Gunakan template berikut untuk dokumentasi hasil investigasi.

```plaintext
================================================
          PHISHING INCIDENT REPORT
================================================

1. INFORMASI INSIDEN

Incident ID       :
Tanggal Insiden   :
Waktu Deteksi     :
Nama Pelapor      :
Nama Analyst      :
Kategori Insiden  : Phishing
Severity          :
Status            :

2. INFORMASI EMAIL

Sender            :
Recipient         :
Subject           :
Message ID        :
Source IP         :
Attachment        :
URL               :

3. HASIL INVESTIGASI

SPF               :
DKIM              :
DMARC             :
URL Reputation    :
Attachment Hash   :
Malware Detection :
User Interaction  :
Credential Leaked :

4. DAMPAK INSIDEN

Jumlah User       :
Jumlah Endpoint   :
Akun Terdampak    :
Data Terdampak    :
Potensi Kebocoran :

5. TINDAKAN RESPONS

[ ] Email Quarantine
[ ] URL Blocked
[ ] Domain Blocked
[ ] Password Reset
[ ] Session Revoked
[ ] MFA Verified
[ ] Endpoint Isolated
[ ] Malware Removed
[ ] Endpoint Scanned
[ ] Recovery Completed

6. HASIL AKHIR

Root Cause        :
Impact            :
Mitigation        :
Recovery          :
Recommendation    :

7. APPROVAL

SOC Analyst       :
IT Security       :
IT Manager        :

================================================
```

## **12. Pencegahan Serangan Phishing**

Langkah pencegahan yang direkomendasikan:

1. Mengaktifkan SPF, DKIM, dan DMARC.
2. Menggunakan email security gateway.
3. Mengaktifkan MFA atau phishing-resistant authentication.
4. Mengimplementasikan DNS filtering.
5. Mengaktifkan EDR pada endpoint.
6. Membatasi macro pada dokumen Office.
7. Melakukan security awareness training.
8. Melakukan simulasi phishing secara berkala.
9. Menerapkan prinsip least privilege.
10. Melakukan monitoring login dan aktivitas email.
11. Mengaktifkan audit log Microsoft 365.
12. Melakukan review kebijakan keamanan email.

## **13. Dokumentasi dan Evidence**

Seluruh bukti investigasi harus disimpan sesuai kebijakan retensi dan chain of custody organisasi.

Jenis bukti:

- Email asli dalam format `.eml` atau `.msg`.
- Email header.
- Screenshot email phishing.
- URL dan domain terkait.
- Hash file attachment.
- Log Wazuh.
- Windows Event Log.
- Log Microsoft 365.
- Hasil analisis VirusTotal atau URLScan.
- Timeline insiden.
- Hasil containment dan recovery.

Pastikan bukti tidak dimodifikasi dan aksesnya dibatasi kepada personel berwenang.

## **14. Referensi**

1. [CISA – Recognize and Report Phishing](https://www.cisa.gov/secure-our-world/recognize-and-report-phishing?utm_source=chatgpt.com).
2. [MITRE ATT&CK – Phishing (T1566)](https://attack.mitre.org/techniques/T1566/?utm_source=chatgpt.com).
3. [Wazuh Documentation](https://documentation.wazuh.com/current/?utm_source=chatgpt.com).
4. [Microsoft – Anti-Phishing Protection](https://learn.microsoft.com/en-us/defender-office-365/anti-phishing-protection-about?utm_source=chatgpt.com).
5. [NIST Cybersecurity Framework](https://www.nist.gov/cyberframework?utm_source=chatgpt.com).

## **15. Struktur Project GitHub**

Agar SOP ini bisa menjadi project portofolio SOC Analyst, saya menyarankan struktur repository berikut:

```plaintext
phishing-detection-response/
│
├── README.md
│
├── docs/
│   ├── SOP-Phishing-Detection-Response.md
│   ├── Incident-Report-Template.md
│   └── Phishing-Investigation-Checklist.md
│
├── detection-rules/
│   ├── wazuh/
│   │   └── local_rules.xml
│   │
│   └── sysmon/
│       └── sysmon-config.xml
│
├── playbooks/
│   ├── email-phishing.md
│   ├── credential-compromise.md
│   ├── malicious-attachment.md
│   └── malicious-url.md
│
├── evidence/
│   └── README.md
│
└── reports/
    └── sample-incident-report.md
```
