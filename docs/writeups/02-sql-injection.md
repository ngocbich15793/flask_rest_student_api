# Investigation 02: SQL Injection trên chức năng tìm kiếm sinh viên

## 1. Tóm tắt
- **Loại cảnh báo:** SQL Injection Detection (Splunk scheduled alert)
- **Mức độ:** High
- **Đối tượng bị tấn công:** `GET /api/students/search`, tham số `q`
- **Kết luận:** True positive: mô phỏng tấn công do tác giả thực hiện trong môi trường lab
- **Dữ liệu bị lộ:** Có. Payload `' OR 1=1--` trả về toàn bộ 3 sinh viên, trong khi tìm kiếm bình thường `q=Minh` chỉ trả 1 bản ghi.
- **Cảnh báo kích hoạt lúc:** 2026-12-02 00:20:01 (+07)

## 2. Phát hiện
- **Rule (SPL):**
```spl
index=appsec_lab path="/api/students/search"
| eval qs=urldecode(query_string)
| where match(qs, "(?i)(union\s+select|or\s+1=1|'--|sleep\(|information_schema)")
| stats count min(_time) as first_seen values(qs) as payloads by ip
| convert ctime(first_seen)
```
- **Lịch chạy:** cron `*/5 * * * *`, time range 60 phút
- **Throttle:** 60 phút, theo `ip`
- **Cảnh báo kích hoạt lúc:** 2026-12-02 00:20:01 (+07)

## 3. Timeline
| Thời gian (+07) | Sự kiện | Nguồn |
|---|---|---|
| 2026-12-02 00:16:27 | Payload `' UNION SELECT null--`, phản hồi 500 | Splunk |
| 2026-12-02 00:20:01 | Alert kích hoạt (lần chạy theo lịch kế tiếp sau sự kiện) | Triggered Alerts |
| 2026-12-02 00:22:06 | Payload `' OR 1=1--`, phản hồi 200 | Splunk |
| 2026-12-02 00:24:01 | Lặp lại cả hai payload (200 và 500) | Splunk |

**Ghi chú:** các payload sau 00:20:01 không sinh cảnh báo mới vì Throttle 60 phút theo `ip`. Một lần kích hoạt cũ lúc 2026-12-01 19:24:37 thuộc đợt test trước, không nằm trong vụ này.

## 4. IOC
- **IP nguồn:** 127.0.0.1 (lab)
- **Endpoint:** GET /api/students/search
- **Payload:** `' OR 1=1--`, `' UNION SELECT null--`
- **Dấu hiệu:** từ khóa SQL (`UNION SELECT`, `OR 1=1`, `'--`) trong `query_string`; phản hồi 500 sau payload

## 5. Ánh xạ MITRE ATT&CK
- **T1190, Exploit Public-Facing Application** (TA0001, Initial Access)

## 6. Phân tích
- `OR 1=1` làm điều kiện WHERE luôn đúng nên truy vấn trả toàn bộ sinh viên thay vì chỉ kết quả khớp từ khóa.
- `UNION SELECT null` gây lỗi 500 vì số cột không khớp truy vấn gốc. Kẻ tấn công thường dùng lỗi này để dò số cột.
- Trang lỗi 500 là trang chung, không lộ câu SQL hay tên bảng cho client.
- **Độ trễ phát hiện:** khoảng 3,5 phút (00:16:27 đến 00:20:01) do alert chạy mỗi 5 phút.
- **Giới hạn của rule:** dựa trên từ khóa nên có thể bỏ sót payload ngụy trang (ví dụ `UN/**/ION`, mã hóa kép).
- **Giới hạn visibility:** chỉ thấy payload gửi qua GET. Payload trong body POST không có trong log.

## 7. Containment và Remediation
**Ngay lập tức:** chặn IP nguồn; rà soát log xem payload nào trả 200 để đánh giá dữ liệu đã lộ; đổi thông tin xác thực DB nếu nghi ngờ bị đọc.
**Dài hạn:** dùng truy vấn tham số hóa thay vì ghép chuỗi (đã áp dụng ở `secure-version`: `text("SELECT * FROM student WHERE name LIKE :q")` với tham số ràng buộc `:q`); tài khoản DB quyền tối thiểu; không trả chi tiết lỗi SQL ra ngoài; thêm WAF.

## 8. Kết quả sau khi vá (`secure-version`)
| | `vulnerable` | `secure-version` |
|---|---|---|
| `q=Minh` (mốc bình thường) | 200, 1 bản ghi | 200, 1 bản ghi |
| `' OR 1=1--` | 200, 3 bản ghi (lộ toàn bộ) | 200, 0 bản ghi |
| `' UNION SELECT null--` | 500 | 200, 0 bản ghi |
| Rule phát hiện | Có | Có (2 sự kiện lúc 2026-12-02 19:44:47) |

Ở `secure-version`, payload được coi là chuỗi tìm kiếm thường nên không khớp sinh viên nào. Rule vẫn ghi nhận vì nó phát hiện nỗ lực tấn công chứ không phụ thuộc kết quả.

## 9. Bài học
Rule vẫn kêu sau khi vá vì nó bắt hành vi tấn công, không bắt kết quả. Với SOC điều này có ích, vì cho biết có người đang dò lỗ hổng dù tấn công thất bại. Tham số hóa chặn được SQLi, còn giám sát cho biết ai đang thử.