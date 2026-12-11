# HEIMDALL — Web Security Header Scanner

Scanner header keamanan web, ditulis Python standar (tanpa install apa-apa).
Cek 10 hal: HTTPS, HSTS, CSP, X-Content-Type-Options, X-Frame-Options,
Referrer-Policy, Permissions-Policy, Cross-Origin (COOP/COEP/CORP),
kebocoran info Server / X-Powered-By, dan flag keamanan cookie.
Hasilnya skor 0–100 + nilai A–F + penjelasan perbaikan pakai bahasa sederhana.

## Cara pakai (Termux / HP)

```bash
# 1. Sekali saja: izinkan Termux baca penyimpanan, lalu install Python
termux-setup-storage
pkg update && pkg install python -y

# 2. Pindah file heimdall.py ke HP (download dari link yang dikirim Muse,
#    atau kirim ke diri sendiri lewat WhatsApp/Telegram lalu pindah ke folder)
#    Misal filenya ada di folder Download:
cd ~/storage/downloads

# 3. Jalankan — ganti URL dengan web yang mau dicek
python heimdall.py https://muchammadleonardtaufikputra-bot.github.io/ornivalis/

#    Kalau tidak isi URL, HEIMDALL akan bertanya dulu:
python heimdall.py

#    Simpan laporan ke file .txt:
python heimdall.py https://contoh.com --save
```

## Cara pakai (laptop / PC)

```bash
python heimdall.py https://contoh.com
```

Butuh Python 3. Tidak perlu `pip install` apa pun.

## Yang dicek

| Cek | Poin | Kalau hilang |
| --- | --- | --- |
| HTTPS | 10 | Data bisa disadap |
| Strict-Transport-Security | 15 | Bisa diturunin ke HTTP polos |
| Content-Security-Policy | 20 | Rentan XSS |
| X-Content-Type-Options | 10 | File jahat bisa kejalanin sebagai script |
| X-Frame-Options | 10 | Rentan clickjacking |
| Referrer-Policy | 5 | Info bocor ke web lain |
| Permissions-Policy | 10 | Fitur browser nganggur (kamera, mic) |
| Cross-Origin (COOP/COEP/CORP) | 10 | Data bisa diintip lintas situs |
| Server tidak bocor | 5 | Penyerang tahu teknologi server |
| X-Powered-By tidak bocor | 5 | Penyerang tahu teknologi server |

Cookie dicek juga (Secure, HttpOnly, SameSite), tapi tidak masuk skor.

## Aturan pakai

Pakai buat web sendiri, atau web yang mengizinkan. Scanner ini cuma membaca
header publik — sama seperti browser saat membuka halaman — tidak menyerang
dan tidak mengirim data apa pun.

## File

- `heimdall.py` — program utama (satu file, Python standar saja)
