# 🔍 SQLi TOOL

![Python](https://img.shields.io/badge/Python-3.x-blue)
![License](https://img.shields.io/badge/License-MIT-green)
![Platform](https://img.shields.io/badge/Platform-Termux%20%7C%20Linux-success)

Tools pencari celah SQL Injection + Dump Database.
Dibuat dengan Python 3. Cocok untuk Termux (Android) & Linux.

## ✨ Fitur
- ✅ Auto-crawl website (cari link & form otomatis)
- ✅ Mode Biasa (cepat) & Mode Teliti (lengkap)
- ✅ Deteksi Error-Based, Boolean-Based, Time-Based
- ✅ Deteksi WAF (Cloudflare, ModSecurity, dll)
- ✅ Progress bar real-time
- ✅ Dump database otomatis via sqlmap / manual
- ✅ Menu interaktif, gampang dipakai

## 📱 Cara Install di Termux

    pkg update -y
    pkg install -y git python
    git clone https://github.com/USERNAME/sqli-tool.git
    cd sqli-tool
    bash install.sh

## ▶️ Cara Menjalankan

    bash run.sh

## 💻 Cara Install di Linux/PC

    git clone https://github.com/USERNAME/sqli-tool.git
    cd sqli-tool
    pip install -r requirements.txt
    python sqli_tool.py

## 🔄 Alur Penggunaan
1. Masukkan website
2. Pilih mode scan (1 = biasa, 2 = teliti)
3. Jika ditemukan celah → tahap dump database
4. Scan website lain? (y/n)

## ⚠️ Catatan
Gunakan hanya pada website milik sendiri atau yang punya izin.

## 📜 License
MIT
