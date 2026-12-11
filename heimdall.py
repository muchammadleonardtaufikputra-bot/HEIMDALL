#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
HEIMDALL — Web Security Header Scanner v1.0
Cek header keamanan sebuah website, kasih skor + saran perbaikan.

Cara pakai:
    python heimdall.py https://contoh.com
    python heimdall.py https://contoh.com --save   (simpan laporan ke file .txt)

Kalau URL tidak diisi, HEIMDALL akan bertanya dulu.
Cuma pakai Python standar (urllib) — tidak butuh install apa-apa.
Jalan di laptop, Termux, dan di mana pun ada Python 3.

Dibuat untuk mengecek web sendiri atau web yang mengizinkan.
Scanner ini cuma membaca header publik (sama seperti browser saat
membuka halaman) — tidak menyerang, tidak mengirim data apa pun.
"""

import sys
import ssl
import urllib.request
import urllib.error
import urllib.parse
from datetime import datetime

VERSION = "1.0"
TIMEOUT = 15
USER_AGENT = "HEIMDALL/1.0 (Web Security Header Scanner)"

# Penjelasan singkat tiap header, pakai bahasa bayi.
PENJELASAN = {
    "HTTPS": "Koneksi terenkripsi. Tanpa HTTPS, data bisa disadap di tengah jalan.",
    "Strict-Transport-Security": "Maksa browser cuma pakai HTTPS, jadi koneksi nggak bisa diturunin ke HTTP polos.",
    "Content-Security-Policy": "Ngatur resource apa aja yang boleh dimuat halaman. Tameng utama lawan serangan XSS.",
    "X-Content-Type-Options": "Ncegah browser nebak-nebak tipe file, biar file jahat nggak kejalanin sebagai script.",
    "X-Frame-Options": "Ncegah web lu di-embed di iframe web lain. Anti clickjacking.",
    "Referrer-Policy": "Ngatur info apa yang dikirim ke web lain saat pengunjung klik link keluar.",
    "Permissions-Policy": "Matiin fitur browser yang nggak dipakai (kamera, mikrofon, GPS).",
    "Cross-Origin (COOP/COEP/CORP)": "Misahin proses halaman dari web lain, biar data nggak bisa diintip lintas situs.",
    "Server": "Ngebocorin teknologi server lu ke penyerang. Mending disembunyiin.",
    "X-Powered-By": "Ngebocorin teknologi server lu ke penyerang. Mending disembunyiin.",
    "Cookie": "Cookie login harus pakai Secure + HttpOnly + SameSite, biar nggak gampang dicuri.",
}


def normalisasi_url(teks):
    """Tambah https:// kalau pengguna cuma ketik domain."""
    teks = teks.strip()
    if not teks:
        return None
    if not teks.startswith(("http://", "https://")):
        teks = "https://" + teks
    return teks


def ambil_header(url):
    """Ambil header dari sebuah URL. Kembalikan dict hasil."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            return {
                "ok": True,
                "status": resp.status,
                "url_akhir": resp.geturl(),
                "headers": resp.headers,
            }
    except urllib.error.HTTPError as e:
        # Error HTTP (404, 403, 500...) tetap membawa header — tetap bisa dicek.
        return {
            "ok": True,
            "status": e.code,
            "url_akhir": e.geturl(),
            "headers": e.headers,
        }
    except ssl.SSLError:
        return {"ok": False, "error": "Sertifikat SSL bermasalah (tidak valid / kedaluwarsa)."}
    except urllib.error.URLError as e:
        return {"ok": False, "error": "Tidak bisa terhubung: %s" % e.reason}
    except Exception as e:  # noqa: BLE001 — tampilkan pesan ramah apa pun errornya
        return {"ok": False, "error": "Gagal: %s" % e}


def cek_http_redirect_ke_https(url_https):
    """Cek apakah versi http:// dialihkan ke https://."""
    parsed = urllib.parse.urlparse(url_https)
    url_http = "http://" + parsed.netloc + (parsed.path or "")
    try:
        req = urllib.request.Request(url_http, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            return resp.geturl().startswith("https://")
    except Exception:  # noqa: BLE001 — http mati pun bukan masalah besar
        return None


def nilai_hsts(nilai):
    """Nilai HSTS dari isi headernya. Kembalikan (skor, catatan)."""
    if nilai is None:
        return 0, "Header tidak ada."
    max_age = None
    for bagian in nilai.split(";"):
        bagian = bagian.strip().lower()
        if bagian.startswith("max-age="):
            try:
                max_age = int(bagian.split("=", 1)[1])
            except ValueError:
                max_age = None
    if max_age is None:
        return 5, "Ada, tapi tanpa max-age (tidak jelas berapa lama berlakunya)."
    if max_age >= 31536000:
        tambahan = ""
        if "includesubdomains" in nilai.lower():
            tambahan = " Termasuk subdomain."
        return 15, "max-age=%d detik (>= 1 tahun).%s" % (max_age, tambahan)
    return 8, "Ada, tapi max-age cuma %d detik (disarankan >= 31536000)." % max_age


def nilai_csp(nilai):
    """Nilai CSP. Kembalikan (skor, catatan)."""
    if nilai is None:
        return 0, "Header tidak ada."
    rendah = nilai.lower()
    if "unsafe-inline" in rendah or "unsafe-eval" in rendah:
        return 12, "Ada, tapi masih mengizinkan 'unsafe-inline' / 'unsafe-eval' (longgar)."
    return 20, "Ada dan terlihat ketat."


def cek_cookie(headers):
    """Cek flag keamanan pada cookie. Kembalikan list catatan."""
    catatan = []
    cookies = headers.get_all("Set-Cookie") or []
    if not cookies:
        return ["Tidak ada cookie yang dikirim server (aman, tidak ada yang perlu dicek)."]
    for cookie in cookies:
        nama = cookie.split(";", 1)[0].strip()
        rendah = cookie.lower()
        kurang = []
        if "secure" not in rendah:
            kurang.append("Secure")
        if "httponly" not in rendah:
            kurang.append("HttpOnly")
        if "samesite" not in rendah:
            kurang.append("SameSite")
        if kurang:
            catatan.append("Cookie '%s' kekurangan flag: %s." % (nama, ", ".join(kurang)))
        else:
            catatan.append("Cookie '%s' sudah lengkap flag keamanannya." % nama)
    return catatan


def scan(url):
    """Jalankan semua pengecekan. Kembalikan (skor, baris_laporan)."""
    hasil = ambil_header(url)
    if not hasil["ok"]:
        return None, ["[GAGAL] %s" % hasil["error"]]

    headers = hasil["headers"]
    skor = 0
    baris = []
    perbaikan = []

    def catat(nama, dapat, maks, status, detail):
        baris.append("[%s] %-26s %2d/%2d  %s" % (status, nama, dapat, maks, detail))
        if status in ("HILANG", "INFO") and nama in PENJELASAN:
            perbaikan.append((nama, PENJELASAN[nama]))

    # 1. HTTPS
    pakai_https = url.lower().startswith("https://")
    if pakai_https:
        skor += 10
        catat("HTTPS", 10, 10, "OK", "Koneksi terenkripsi.")
        redirect = cek_http_redirect_ke_https(url)
        if redirect is True:
            baris.append("      -> http:// otomatis dialihkan ke https:// (bagus).")
        elif redirect is False:
            baris.append("      -> http:// TIDAK dialihkan ke https:// (pengunjung bisa nyasar ke versi polos).")
    else:
        catat("HTTPS", 0, 10, "HILANG", "Masih pakai http:// polos.")
        perbaikan.append(("HTTPS", PENJELASAN["HTTPS"]))

    # 2. HSTS
    dapat, detail = nilai_hsts(headers.get("Strict-Transport-Security"))
    skor += dapat
    catat("Strict-Transport-Security", dapat, 15, "OK" if dapat >= 15 else ("HILANG" if dapat == 0 else "INFO"), detail)

    # 3. CSP
    dapat, detail = nilai_csp(headers.get("Content-Security-Policy"))
    skor += dapat
    catat("Content-Security-Policy", dapat, 20, "OK" if dapat >= 20 else ("HILANG" if dapat == 0 else "INFO"), detail)

    # 4. X-Content-Type-Options
    nilai = headers.get("X-Content-Type-Options")
    if nilai and nilai.strip().lower() == "nosniff":
        skor += 10
        catat("X-Content-Type-Options", 10, 10, "OK", "nosniff.")
    else:
        catat("X-Content-Type-Options", 0, 10, "HILANG", "Header tidak ada / bukan nosniff.")

    # 5. X-Frame-Options
    nilai = headers.get("X-Frame-Options")
    if nilai and nilai.strip().upper() in ("DENY", "SAMEORIGIN"):
        skor += 10
        catat("X-Frame-Options", 10, 10, "OK", nilai.strip() + ".")
    else:
        catat("X-Frame-Options", 0, 10, "HILANG", "Header tidak ada.")

    # 6. Referrer-Policy
    nilai = headers.get("Referrer-Policy")
    if nilai:
        skor += 5
        catat("Referrer-Policy", 5, 5, "OK", nilai.strip() + ".")
    else:
        catat("Referrer-Policy", 0, 5, "HILANG", "Header tidak ada.")

    # 7. Permissions-Policy
    nilai = headers.get("Permissions-Policy")
    if nilai:
        skor += 10
        catat("Permissions-Policy", 10, 10, "OK", "Ada.")
    else:
        catat("Permissions-Policy", 0, 10, "HILANG", "Header tidak ada.")

    # 8. Cross-Origin (COOP + COEP + CORP)
    dapat_co = 0
    ada = []
    if headers.get("Cross-Origin-Opener-Policy"):
        dapat_co += 4
        ada.append("COOP")
    if headers.get("Cross-Origin-Embedder-Policy"):
        dapat_co += 3
        ada.append("COEP")
    if headers.get("Cross-Origin-Resource-Policy"):
        dapat_co += 3
        ada.append("CORP")
    skor += dapat_co
    if dapat_co:
        catat("Cross-Origin (COOP/COEP/CORP)", dapat_co, 10, "OK", "Ada: %s." % ", ".join(ada))
    else:
        catat("Cross-Origin (COOP/COEP/CORP)", 0, 10, "HILANG", "Ketiga header tidak ada.")

    # 9. Server disclosure
    nilai = headers.get("Server")
    if nilai:
        catat("Server", 0, 5, "INFO", "Membocorkan: %s" % nilai.strip()[:60])
    else:
        skor += 5
        catat("Server", 5, 5, "OK", "Tidak membocorkan info server.")

    # 10. X-Powered-By disclosure
    nilai = headers.get("X-Powered-By")
    if nilai:
        catat("X-Powered-By", 0, 5, "INFO", "Membocorkan: %s" % nilai.strip()[:60])
    else:
        skor += 5
        catat("X-Powered-By", 5, 5, "OK", "Tidak membocorkan info teknologi.")

    # Cookie (info saja, tidak masuk skor)
    baris.append("")
    baris.append("Cookie:")
    for c in cek_cookie(headers):
        baris.append("  - " + c)

    # Nilai akhir
    if skor >= 90:
        nilai_akhir = "A (Sangat bagus)"
    elif skor >= 80:
        nilai_akhir = "B (Bagus)"
    elif skor >= 70:
        nilai_akhir = "C (Cukup)"
    elif skor >= 60:
        nilai_akhir = "D (Kurang)"
    else:
        nilai_akhir = "F (Perlu banyak perbaikan)"

    kepala = [
        "=" * 58,
        " HEIMDALL — Web Security Header Scanner v%s" % VERSION,
        "=" * 58,
        "Target   : %s" % url,
        "URL akhir: %s" % hasil["url_akhir"],
        "Status   : %s" % hasil["status"],
        "-" * 58,
    ]
    ekor = [
        "-" * 58,
        "SKOR: %d/100  —  Nilai: %s" % (skor, nilai_akhir),
        "=" * 58,
    ]
    if perbaikan:
        ekor.append("")
        ekor.append("Yang perlu diperbaiki (bahasa bayi):")
        for nama, jelas in perbaikan:
            ekor.append("  * %s — %s" % (nama, jelas))

    return skor, kepala + baris + ekor


def main():
    args = [a for a in sys.argv[1:] if a != "--save"]
    simpan = "--save" in sys.argv[1:]

    if args:
        url = normalisasi_url(args[0])
    else:
        url = normalisasi_url(input("Masukkan URL web yang mau dicek: "))

    if not url:
        print("URL kosong. Contoh: python heimdall.py https://contoh.com")
        sys.exit(1)

    print("Mengecek %s ..." % url)
    skor, laporan = scan(url)
    teks = "\n".join(laporan)
    print()
    print(teks)

    if simpan and skor is not None:
        nama_host = urllib.parse.urlparse(url).netloc.replace(":", "_")
        nama_file = "heimdall-%s-%s.txt" % (nama_host, datetime.now().strftime("%Y%m%d-%H%M"))
        with open(nama_file, "w", encoding="utf-8") as f:
            f.write(teks + "\n")
        print()
        print("Laporan disimpan ke: %s" % nama_file)


if __name__ == "__main__":
    main()
