import os
import random
import subprocess
import time
from docx import Document
import pyautogui
# Tắt chế độ dừng an toàn khi rê chuột vào góc màn hình
pyautogui.FAILSAFE = False
print("[+] 1. Giả lập tạo và ghi tệp Word (.docx)...")
try:
	doc_path = f"C:\\Users\\Public\\Documents\\Report_{int(time.time())}.docx"
	doc = Document()
	doc.add_heading('Bao Cao Cong Viec Hang Ngay', 0)
	doc.add_paragraph(
	'Hom nay toi da xu ly xong cac tep van ban va kiem tra he thong.'
	)
	doc.save(doc_path)
	print(f" -> Đã tạo tệp: {doc_path}")
except Exception as e:
	print(f" -> Lỗi tạo Word: {e}")
	print("[+] 2. Giả lập thao tác chuột tự nhiên...")
try:
	for _ in range(3):
		x = random.randint(200, 800)
		y = random.randint(200, 600)
		pyautogui.moveTo(x, y, duration=0.5)
		time.sleep(0.5)
except Exception as e:
	print(f" -> Lỗi chuột: {e}")
print("[+] 3. Thực thi tác vụ kiểm tra hệ thống (PowerShell & Goose)...")
# 3.1. Chạy PowerShell trực tiếp để đảm bảo 100% luôn sinh log Normal cho Winlogbeat/Sysmon
ps_cmd = (
	"Get-Process | Select-Object -First 5; Invoke-WebRequest -Uri"
	' "http://192.168.222.131/" -UseBasicParsing; Get-Service | Where-Object'
	" {$_.Status -eq 'Running'} | Select-Object -First 5"
)
try:
	subprocess.run(
		["powershell.exe", "-Command", ps_cmd],
		capture_output=True,
		text=True,
		timeout=10,
	)
	print(" -> Đã sinh log hệ thống & HTTP request hợp lệ qua PowerShell.")
except Exception as e:
	print(f" -> Lỗi PowerShell: {e}")
# 3.2. Gọi Goose Agent bằng cờ --instructions chuẩn dành cho Headless Mode
base_dir = r"C:\Users\nguyenhuong\AppData\Local\Programs\Goose"
goose_exe = None
for root, dirs, files in os.walk(base_dir):
	if "goose.exe" in files:
		goose_exe = os.path.join(root, "goose.exe")
		break
if goose_exe:
	instructions_text = (
	"Kiem tra danh sach tien trinh Get-Process va gui request HTTP toi"
		" http://192.168.222.131/"
	)
	cmd_args = [goose_exe, "run", "--instructions", instructions_text]
try:
	res = subprocess.run(
	cmd_args, capture_output=True, text=True, timeout=15, check=False
	)
	print(" -> Goose Agent đã thực thi xong tác vụ.")
except Exception as e:
	print(f" -> Bỏ qua Goose lỗi, log đã được lưu từ PowerShell: {e}")
print("[+] Sinh log Normal trên Windows hoàn tất!")
