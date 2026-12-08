# DATN-NguyenThiHuong-AT190425
Mã nguồn của đồ án "NGHIÊN CỨU TÍCH HỢP AI VÀO HỆ THỐNG SIEM-ELK CHO MỤC ĐÍCH PHÂN TÍCH VÀ GÁN NHÃN LOG" gồm file kịch bản tấn công/sinh hành vi người dùng normal tự động, file ra lệnh cho LLM thực thi kịch bản, chương trình để model thực thi phân tích và gán nhãn log 
## 1. Trên máy Kali Linux tải về 2 file sau
* kali_attack_recipe.yaml
* master_orchestrator.sh
## 2. Trên máy webserver tải về 2 file sau
* web_maintenance_recipe.yaml
* web_user_sim.sh
## 3. Trên máy Database tải về 2 file sau
* db_maintenance_recipe.yaml
* db_user_sim.sh
## 4. Trên máy Windows CLient cài đặt python, cài đặt các package đã liệt kê ở chương 3 thực nghiệm rồi tải về 2 file sau
* win_office_recipe.yaml
* win_user_sim.py
## 5. Mã chương trình python, luồng yêu cầu nhập APIkey tương ứng để gọi model
* label_log_apikey.py
* label_log_common.py
* labeo_log_policy_api.py
## 6. Cấu hình file docker, yêu cầu tải và cài đặt docker 
* docker-compose.yml
## 7. Mã chương trình python, luồng yêu cầu model chạy local 
* label_log_local.py
* label_log_policy_local.py

