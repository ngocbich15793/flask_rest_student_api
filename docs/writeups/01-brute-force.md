# Investigation 01: Brute-force tấn công trang đăng nhập

## 1. Tóm tắt
- **Loại cảnh báo:** Brute Force Login Detection (Splunk scheduled alert)
- **Mức độ:** Medium
- **Đối tượng bị tấn công:** `POST /ui/login`
- **Kết luận:** True positive: mô phỏng tấn công do tác giả thực hiện trong môi trường lab
- **Dữ liệu bị lộ:** Không

## 2. Phát hiện
- **Rule (SPL):**
```spl
index=appsec_lab path="/ui/login" method="POST" status_code=401
| bucket _time span=1m
| stats count by ip, _time
| where count >= 5
```
- **Lịch chạy:** cron `*/5 * * * *`, time range 60 phút
- **Throttle:** 60 phút, theo `ip`
- **Cảnh báo kích hoạt lúc:** 2026-11-25 13:55:00 (+07)

## 3. Timeline
| Thời gian (+07) | Sự kiện | Nguồn |
|---|---|---|
| 2026-11-25 13:53 | 8 lần đăng nhập sai (401) từ 127.0.0.1 | Splunk |
| 2026-11-25 13:54 | 7 lần đăng nhập sai tiếp theo | Splunk |
| 2026-11-25 13:55 | Alert kích hoạt | Triggered Alerts |
| 2026-11-25 13:53 đến 13:55 | Không có phản hồi 302 (đăng nhập thành công) | Splunk |

**Ghi chú:** cùng index còn các đợt test khác (25/11 00:06 có 9 lần sai; 29/11 07:54 có 11 lần và 07:55 có 6 lần). Các đợt này không thuộc vụ điều tra này. Một số phút chỉ có 1 lần sai (13:58, 30/11 23:59), dưới ngưỡng 5 nên không phải dấu hiệu tấn công.


## 4. IOC
- **IP nguồn:** 127.0.0.1 (lab; ngoài thực tế là IP của kẻ tấn công)
- **Endpoint:** POST /ui/login
- **Dấu hiệu:** >= 5 phản hồi 401 trong 1 phút từ cùng 1 IP
- **Tổng số lần thử:** 15 trong 2 phút

## 5. Ánh xạ MITRE ATT&CK
- **T1110.001, Brute Force: Password Guessing** (TA0006, Credential Access)

## 6. Phân tích
- Trong lab, đợt này do tôi nhập sai dồn dập bằng tay. Ngoài thực tế, 7-8 lần/phút kéo dài nhiều phút là dấu hiệu của công cụ tự động.
- Nhánh `vulnerable` lưu mật khẩu plaintext, nên nếu DB bị lộ thì lộ toàn bộ mật khẩu.
- **Giới hạn visibility:** middleware không log body của POST nên không biết username bị thử. Không phân biệt được một tài khoản bị dò hay nhiều tài khoản (password spraying).
- **Giới hạn của rule:** ngưỡng theo từng phút bỏ sót brute-force chậm (ví dụ 4 lần/phút kéo dài 10 phút). Đề xuất rule bổ sung (chưa triển khai): `bucket span=10m`, `count >= 10`.

## 7. Containment và Remediation
**Ngay lập tức:** chặn IP nguồn ở tường lửa hoặc reverse proxy; khóa tài khoản bị nhắm nếu xác định được; đặt lại mật khẩu nếu có đăng nhập thành công.
**Dài hạn:** giới hạn số lần thử (rate limiting, ví dụ Flask-Limiter); khóa tạm tài khoản sau N lần sai; băm mật khẩu bằng bcrypt (đã có ở `secure-version`); bật MFA; log thêm username bị thử (không log mật khẩu).

## 8. Bài học
- Rule đếm theo từng phút, nên thao tác tay rải rác không mô phỏng được brute-force: có phút 11 lần, có phút chỉ 1 lần. Phải gõ dồn dập thì mới vượt ngưỡng.
- Đợt 15 lần thực tế bị tách thành 8 và 7 vì `bucket span=1m` cắt theo ranh giới phút. Đây là điểm yếu của cách đếm theo phút.
- Cần Throttle vì time range 60 phút khiến cùng một vụ bị báo lại ở nhiều lần chạy liên tiếp.