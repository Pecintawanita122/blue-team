
# Project Title

A brief description of what this project does and who it's for


## Authors

- [@octokatherine](https://www.github.com/octokatherine)


## Documentation

[Documentation](https://linktodocumentation)

# SOP: Penanganan Kenaikan Memori (RAM) & Pembatasan Kontainer SQL Server

| Atribut | Keterangan |
| --- | --- |
| **Dokumen ID** | SOP-OPS-MEM-001 |
| **Versi** | 1.0 |
| **Tanggal Efektif** | 29 Desember 2026 |
| **Target Sistem** | Host Linux (`ppl`) dengan Docker (`ppl-db-data` / SQL Server), MariaDB, Nginx/PHP-FPM, Kaspersky (`kfl`), dan `infra-monitor-agent` |
| **Pemilik / Pelaksana** | System Administrator / DevOps Engineer |
| **Eskalasi Keamanan** | Security Operations / Incident Response (hanya jika ada IoC) |

---

## 1. Tujuan & Ruang Lingkup

SOP ini mengatur prosedur standar untuk mendiagnosis, mengklasifikasikan, memitigasi, dan memverifikasi kenaikan penggunaan RAM pada server Linux yang menjalankan SQL Server di dalam kontainer Docker (`ppl-db-data`), termasuk penentuan batas apakah kejadian tersebut merupakan insiden operasional atau insiden siber (*cyber incident*).

## 2. Klasifikasi & Kriteria Eskalasi

* **Insiden Operasional / Anomali Kapasitas (Default untuk temuan saat ini):** Penggunaan RAM tinggi dipicu proses sah (misalnya `sqlservr` tanpa `HostConfig.Memory` / `MSSQL_MEMORY_LIMIT_MB`), *buffer pool* tumbuh wajar, atau *swap* terisi tanpa bukti kompromi.
* **Eskalasi ke *Cyber Incident*:** Wajib diesksekusi jika ditemukan indikator kompromi (IoC), seperti *binary*/kontainer/cron asing, *reverse shell*, *ransomware*/enkripsi paksa, serangan *DoS/DDoS* terkonfirmasi, atau *brute-force*/login sukses tidak sah.

## 3. Prasyarat & Keamanan

* Akses SSH ke *host* dengan hak `sudo` dan izin menjalankan perintah `docker`.
* Peringatan kredensial: output `docker inspect` dapat memuat `MSSQL_SA_PASSWORD` dalam teks polos. Jangan simpan log mentah di tiket publik; lakukan rotasi *password* `sa` setelah pemulihan.
* Konfirmasi *maintenance window* jika *recreate* kontainer berpotensi memutus koneksi aplikasi (`ppl-portos-backend-1`).

---

## 4. Prosedur Operasional

### Tahap 1 — Triage & Identifikasi Sumber RAM

1. Cek ringkasan memori dan *swap*:
```bash
free -h
vmstat 1 5

```


*Catatan:* `si` dan `so` adalah nama kolom *swap in/out* di `vmstat`, bukan perintah.
2. Identifikasi proses teratas berdasarkan RSS/%MEM:
```bash
ps aux --sort=-%mem | head -n 15

```


3. Jika ada kontainer Docker, cek konsumsi dan batasnya:
```bash
docker stats --no-stream

```


4. **Kriteria keputusan:** Jika satu kontainer/proses mendominasi tanpa batas memori (`LIMIT` = kapasitas *host* / `HostConfig.Memory = 0`), lanjut ke Tahap 2.

### Tahap 2 — Pemeriksaan Log & Layanan Pendukung

1. Periksa log kontainer SQL Server (bukan `journalctl -u mssql-server`):
```bash
docker logs --tail 100 ppl-db-data

```


2. Periksa unit `systemd` aktif di *host* (misalnya `mariadb.service`, `kfl.service`, `nginx.service`, `php8.3-fpm.service`, `infra-monitor-agent.service`):
```bash
systemctl list-units --type=service --state=running

```


3. Periksa batas memori dan *mount* volume persisten:
```bash
docker inspect ppl-db-data --format '{{.HostConfig.Memory}} | {{.Config.Env}}'
docker inspect ppl-db-data --format '{{range .Mounts}}{{.Type}}: {{.Source}} -> {{.Destination}} ({{.RW}}){{"\n"}}{{end}}'

```


*Checkpoint:* Pastikan `/var/opt/mssql` terhubung ke volume persisten (`RW: true`, misalnya `ppl-portos-devdata`).

### Tahap 3 — Backup & Pencatatan Konfigurasi (Wajib Sebelum Recreate)

1. Buat arsip *backup* volume sebelum kontainer dibuat ulang:
```bash
sudo tar -czf ~/backup-ppl-portos-devdata-$(date +%F).tar.gz -C /var/lib/docker/volumes/ppl-portos-devdata/_data .
ls -lh ~/backup-ppl-portos-devdata-*.tar.gz

```


2. Catat *network*, *port bindings*, *restart policy*, *image tag*, dan *working dir* Compose (jika ada):
```bash
docker inspect ppl-db-data --format 'Image: {{.Config.Image}} | Networks: {{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}| Ports: {{json .HostConfig.PortBindings}} | Restart: {{.HostConfig.RestartPolicy.Name}}'
docker inspect ppl-db-data --format '{{index .Config.Labels "com.docker.compose.project.working_dir"}}'

```



### Tahap 4 — Penerapan Batas Memori (`ppl-db-data`)

Pilih metode sesuai pengelolaan kontainer (acuan awal untuk RAM 7,8 GiB berdampingan dengan MariaDB & agen keamanan: **limit Docker 4 GB**, **SQL Server `MSSQL_MEMORY_LIMIT_MB` 3072 MB**):

* **Opsi A — Docker Compose:**
1. Tambahkan batas memori (`mem_limit: 4g`, `memswap_limit: 6g` atau sesuai kebijakan *host*) dan variabel lingkungan `MSSQL_MEMORY_LIMIT_MB: "3072"` pada layanan `ppl-db-data`.
2. Terapkan perubahan:
```bash
docker compose up -d

```




* **Opsi B — `docker run`:**
1. Hentikan dan hapus kontainer lama:
```bash
docker stop ppl-db-data && docker rm ppl-db-data

```


2. Jalankan ulang dengan *image tag* asli, *volume* persisten, *network/port* yang sama, serta batas memori:
```bash
docker run -d \
  --name ppl-db-data \
  --restart unless-stopped \
  --network <network> \
  --memory=4g \
  --memory-swap=6g \
  -v ppl-portos-devdata:/var/opt/mssql \
  -e ACCEPT_EULA=Y \
  -e MSSQL_PID=developer \
  -e MSSQL_MEMORY_LIMIT_MB=3072 \
  -e MSSQL_SA_PASSWORD='<password_baru>' \
  <image_tag_asli>

```




*Catatan:* Hindari menyamakan `--memory-swap` dengan `--memory` tanpa pengujian *swap* karena dapat memicu gagal *start* atau OOM saat *recovery*.

### Tahap 5 — Verifikasi Pasca-Perubahan

1. Pantau *startup* dan *recovery* database:
```bash
docker logs --tail 30 ppl-db-data

```


2. Pastikan batas memori aktif dan tekanan *host* membaik:
```bash
docker inspect ppl-db-data --format '{{.HostConfig.Memory}}'
docker stats --no-stream ppl-db-data
free -h
vmstat 1 5

```


3. **Kriteria lulus:** `HostConfig.Memory` bukan `0`, kolom `LIMIT` pada `docker stats` sesuai target, `available` RAM meningkat/stabil, `si`/`so` mendekati `0`, dan aplikasi *backend* dapat terhubung normal.

### Tahap 6 — Hardening & Tindak Lanjut

1. **Rotasi kredensial:** Ganti *password* `sa` apabila pernah terekpos di *output* inspeksi/log, lalu perbarui konfigurasi aplikasi secara aman.
2. **Audit database & layanan pendamping:** Evaluasi kebutuhan database non-produksi/cadangan (`ppldev`, `pplsims`, `pplsim`) dan pantau RSS `mariadbd` serta `kfl` agar tidak saling berebut memori.
3. **Peninjauan limit:** Jika setelah batas dipasang terjadi *Long Sync IO* berulang atau latensi API naik, evaluasi kenaikan limit bertahap atau kapasitas RAM *host*.

---

## 5. Dokumentasi Tiket & Bukti Kerja

Catat minimal informasi berikut pada tiket insiden/perubahan:

* Klasifikasi (*Capacity / Performance Issue* vs *Cyber Incident*).
* Snapshot sebelum/sesudah: `free -h`, `docker stats --no-stream`, dan `HostConfig.Memory`.
* Lokasi dan ukuran file *backup* volume (`~/backup-ppl-portos-devdata-*.tar.gz`).
* Status rotasi *password* `sa` dan hasil uji konektivitas aplikasi.
## Acknowledgements

 - [Awesome Readme Templates](https://awesomeopensource.com/project/elangosundar/awesome-README-templates)
 - [Awesome README](https://github.com/matiassingers/awesome-readme)
 - [How to write a Good readme](https://bulldogjob.com/news/449-how-to-write-a-good-readme-for-your-github-project)

