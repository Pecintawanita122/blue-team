A. Cari seluruh login SSH yang berhasil
sudo journalctl -u ssh --since "24 hours ago" --no-pager | grep "Accepted"


Tujuannya mencari seluruh autentikasi SSH yang berhasil.

B. Cari seluruh percobaan login gagal
sudo journalctl -u ssh --since "24 hours ago" --no-pager | grep -E "Failed password|Invalid user"


C. Periksa riwayat login
last -ai | head -30


Untuk melihat IP sumber dan waktu login.

D. Periksa riwayat login yang gagal
sudo lastb -ai | head -30


E. Periksa konfigurasi keamanan SSH
sudo sshd -T | grep -E "permitrootlogin|passwordauthentication|maxauthtries"


Perhatikan:
- permitrootlogin no → login root melalui SSH dilarang.
- passwordauthentication no → autentikasi password dinonaktifkan.
- maxauthtries 3 → maksimal tiga percobaan autentikasi per koneksi.

Cek koneksi jaringan & listening port yang tidak biasa:

Bash
ss -tunap | head -n 50
