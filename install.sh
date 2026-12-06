#!/data/data/com.termux/files/usr/bin/bash
echo "[*] Memperbarui Termux..."
pkg update -y && pkg upgrade -y
echo "[*] Install Python & Git..."
pkg install -y python git
echo "[*] Install module Python..."
pip install -r requirements.txt
echo ""
echo "[✓] Selesai! Jalankan program dengan: bash run.sh"
