# Investigation 04: Stored XSS trên tên sinh viên (detection gap)

## 1. Tóm tắt
- **Loại:** Không có alert nào kích hoạt (detection gap)
- **Mức độ:** High
- **Đối tượng bị tấn công:** `POST /ui/students/create` (nhập), hiển thị tại `GET /ui/students`, trường Name
- **Kết luận:** XSS thực thi được nhưng log không có dấu vết payload. Hệ thống hiện tại không phát hiện được lớp tấn công này
- **Dữ liệu bị lộ:** Chưa đánh giá. PoC chỉ dùng `alert(1)`, chưa kiểm tra việc đánh cắp phiên

## 2. Phát hiện
- **Rule (SPL):** Không có. Không thể viết rule vì payload không có trong log.
- **Truy vấn kiểm chứng (chạy tay):**

```spl
index=appsec_lab method="POST" | table _time path user status_code query_string
```
```spl
index=appsec_lab "script"
```
- **Kết quả:**
  - Last 60 minutes (9:35 đến 10:35, ngày 2026-12-03): chỉ thấy `GET` và `POST /ui/login`; không có dòng `POST /ui/students/create` nào, dù sinh viên ID 7 đã được tạo trước 10:32:00.
  - All time: `index=appsec_lab "script"` trả 0 sự kiện.
- **Kiểm tra file log:** `(Select-String -Path .\logs\access.log -SimpleMatch '<script').Count` trả **0**.

## 3. Timeline
| Thời gian (+07) | Sự kiện | Nguồn |
|---|---|---|
| 2026-12-03 10:31:14 | Đăng nhập `leanh123` (POST `/ui/login`, 302) | Splunk |
| 10:31:24 | Mở form `GET /ui/students/create`, 200 | Splunk |
| (không có dòng) | Tạo sinh viên ID 7 với tên `<script>alert(1)</script>`; không có dòng POST nào trong Splunk 60 phút | Splunk |
| 10:32:00 | `GET /ui/students`, 200; hộp thoại `alert(1)` hiện, cột Name của ID 7 trống | Splunk, ảnh |
| (không xác định giờ) | `secure-version`: tạo ID 8 `<script>alert(2)</script>`; không có hộp thoại, tên hiện nguyên chữ | Ảnh |

![XSS chạy trên vulnerable](../images/04-xss-alert-vulnerable.png)
![Splunk: không có POST tạo sinh viên](../images/04-xss-splunk-post.png)
![secure-version hiển thị nguyên chữ](../images/04-xss-secure-escaped.png)

## 4. IOC
- **Payload:** `<script>alert(1)</script>` trong trường Name
- **Trong log:** không có IOC (query_string rỗng, body không được ghi)
- **Dấu hiệu duy nhất:** bản ghi trong DB chứa `<script`; trên `vulnerable`, cột Name trống trên giao diện. Truy vấn rà soát (chưa chạy): `SELECT id, name FROM student WHERE name ILIKE '%<script%'`

## 5. Ánh xạ MITRE ATT&CK
- **T1190, Exploit Public-Facing Application** (TA0001, Initial Access)
- Tùy chọn: **T1059.007, JavaScript** (thực thi phía trình duyệt nạn nhân)

## 6. Phân tích
- Payload lưu trong DB, chạy mỗi lần ai mở `/ui/students` (stored XSS). Tên trống vì trình duyệt coi chuỗi là thẻ HTML.
- **Nguyên nhân gốc:** ở `vulnerable`, template dùng `{{ s.name | safe }}` (`list.html:33`), tắt cơ chế tự escape của Jinja2 nên `<script>` được chèn nguyên vào HTML.
- **Giới hạn visibility:** middleware chỉ log `path`, `query_string`, `status_code`, không log body POST, nên payload gửi qua form vô hình. Log của `GET /ui/students` không cho biết người xem nào đã chạy script.
- **Không có alert** không có nghĩa là không có tấn công.
- **Quan sát chưa giải thích:** lần tạo ID 7 (trước 10:32:00) không có dòng `POST /ui/students/create` nào trong Splunk 60 phút. Số dòng `POST /ui/students/create`: Splunk All time 5, Splunk Last 24 hours 2 (10:37:40 và 10:42:59), `access.log` 6 (gồm các lần tạo cũ nên chưa so sánh trực tiếp được). Nguyên nhân chưa xác định.
- **Lựa chọn của tôi:** ghi nhận hạn chế, chưa mở rộng log body (chưa triển khai).


## 7. Containment và Remediation
**Ngay lập tức:** xóa bản ghi chứa script; rà soát DB tìm `<script`; vô hiệu phiên của tài khoản đã mở trang bị ảnh hưởng.
**Dài hạn:** escape đầu ra (đã áp dụng ở `secure-version`: bỏ bộ lọc `| safe` ở `app/templates/students/list.html:33`, tức `{{ s.name | safe }}` thành `{{ s.name }}`, để Jinja2 tự escape ký tự HTML); kiểm tra đầu vào (chưa triển khai); header CSP (chưa triển khai); cờ HttpOnly cho cookie phiên (chưa kiểm tra); log body có chọn lọc, loại trừ trường mật khẩu (chưa triển khai); WAF.

## 8. Kết quả sau khi vá (`secure-version`)
| | `vulnerable` | `secure-version` |
|---|---|---|
| Payload thử | `<script>alert(1)</script>` | `<script>alert(2)</script>` |
| Script chạy | Có (hộp thoại) | Không |
| Hiển thị tên | Trống | Nguyên chữ |
| Payload có trong log | Không | Không |
| Rule phát hiện | Không có | Không có |

*Hai payload khác số để phân biệt trong ảnh; cùng cấu trúc.*

## 9. Bài học
(1) "không có alert" khác "không có tấn công"; (2) phòng thủ chính cho XSS nằm ở ứng dụng (escape đầu ra), log chỉ hữu ích khi có visibility; (3) mở rộng log body phải cân nhắc dữ liệu nhạy cảm như mật khẩu.