#!/bin/bash
# SCRIPT MÔ PHỎNG DBA / NGƯỜI DÙNG TRÊN UBUNTU DB SERVER (192.168.xxx.xxx)
echo "[+] 1. Khởi tạo quyền uinput cho ydotool..."
sudo modprobe uinput 2>/dev/null
sudo chmod 666 /dev/uinput 2>/dev/null
# Bật daemon ydotoold nếu chưa chạy
if command -v ydotoold &> /dev/null; then
	if ! pgrep -x "ydotoold" > /dev/null; then
		sudo ydotoold --socket-path=/tmp/.ydotool_socket &
		sleep 1
	fi
fi
echo "[+] 2. Thực thi lệnh kiểm tra MariaDB (Sinh log Systemd & Query)..."
systemctl status mariadb > /dev/null 2>&1 || true
# Thử nghiệm gõ phím ydotool an toàn (nếu lỗi sẽ tự động bỏ qua không sập script)
if command -v ydotool &> /dev/null && pgrep -x "ydotoold" > /dev/null; then
	YDOTOOL_SOCKET=/tmp/.ydotool_socket ydotool type "sudo systemctl status mariadb" 2>/dev/null || true
fi
echo "[+] 3. Gọi Goose Agent thực hiện kịch bản bảo trì CSDL..."
goose run --recipe ~/db_maintenance_recipe.yaml --instructions "Bat dau thuc hien bao tri DB" 2>/dev/null || \
goose run --instructions "Kiem tra systemctl status mariadb" 2>/dev/null || true
echo "[+] 4. Giả lập truy vấn SQL trực tiếp qua MySQL/MariaDB Client..."
mysql -e "SHOW DATABASES;" > /dev/null 2>&1 || mariadb -e "SHOW DATABASES;" > /dev/null 2>&1 || true
mysql -e "SELECT 1;" > /dev/null 2>&1 || mariadb -e "SELECT 1;" > /dev/null 2>&1 || true
echo "[+] Tự động sinh log Normal trên DB Server hoàn tất!"
 
