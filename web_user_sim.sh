#!/bin/bash
# SCRIPT MÔ PHỎNG NGƯỜI DÙNG/ADMIN TRÊN UBUNTU WEB SERVER (192.168.222.131)
echo "[+] 1. Khởi tạo quyền uinput cho ydotool..."
sudo modprobe uinput 2>/dev/null
sudo chmod 666 /dev/uinput 2>/dev/null
# Khởi chạy daemon ydotoold ngầm nếu chưa chạy
if command -v ydotoold &> /dev/null; then
	if ! pgrep -x "ydotoold" > /dev/null; then
		sudo ydotoold --socket-path=/tmp/.ydotool_socket &
		sleep 1
	fi
fi
echo "[+] 2. Thực thi lệnh kiểm tra hệ thống (Sinh log Nginx & Systemd)..."
systemctl status nginx > /dev/null 2>&1
tail -n 10 /var/log/nginx/access.log > /dev/null 2>&1
# Thử nghiệm gõ phím ydotool an toàn (bỏ qua nếu không có màn hình GUI)
if command -v ydotool &> /dev/null && pgrep -x "ydotoold" > /dev/null; then
	YDOTOOL_SOCKET=/tmp/.ydotool_socket ydotool type "systemctl status nginx" 2>/dev/null || true
fi
echo "[+] 3. Gọi Goose Agent thực hiện kịch bản bảo trì trang Web nội bộ..."
goose run --recipe ~/web_maintenance_recipe.yaml --instructions "Bat dau thuc hien bao tri" 2>/dev/null || \
goose run --instructions "Kiem tra df -h va status nginx" 2>/dev/null || true
echo "[+] 4. Giả lập cURL kiểm tra các trang nội bộ (Benign Log cho Nginx)..."
curl -s http://127.0.0.1/ > /dev/null
curl -s [suspicious link removed] > /dev/null
curl -s [suspicious link removed] > /dev/null
echo "[+] Tự động sinh log Normal trên WebServer hoàn tất!"
