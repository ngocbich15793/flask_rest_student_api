# Investigation 03: IDOR trên trang chi tiết sinh viên

## 1. Tóm tắt
- **Loại cảnh báo:** IDOR Enumeration Detection (Splunk scheduled alert)
- **Mức độ:** High
- **Đối tượng bị tấn công:** `GET /ui/students/<id>`
- **Kết luận:** True positive: mô phỏng tấn công do tác giả thực hiện trong môi trường lab
- **Dữ liệu bị lộ:** Có. Người chưa đăng nhập đọc được thông tin 3 sinh viên (ID 1, 5, 6)

## 2. Phát hiện
- **Rule (SPL) đã lưu trong alert, chạy lúc 20:55:**

```spl
index=appsec_lab user="anonymous"
| regex path="^/ui/students/\d+$"
| rex field=path "^/ui/students/(?<student_id>\d+)$"
| stats dc(student_id) as ids_tried values(student_id) as ids count(eval(status_code=200)) as leaked count(eval(status_code=302)) as redirected count(eval(status_code=404)) as not_found by ip
| where ids_tried >= 5
```
- **Lưu ý:** `leaked` đếm **số request** trả 200, không phải số ID bị lộ (cùng ID có thể bị đọc nhiều lần). Trong lần chạy 20:55, `leaked = 4` nhưng chỉ có 3 ID khác nhau bị lộ (1, 5, 6).

- **Lịch chạy:** cron `*/5 * * * *`, time range 60 phút
- **Throttle:** 60 phút, theo `ip`
- **Cảnh báo kích hoạt lúc:** 2026-12-02 20:55:00 (+07)

## 3. Timeline
| Thời gian (+07) | Sự kiện | Nguồn |
|---|---|---|
| 20:50:51 | Truy cập ẩn danh `/ui/students/1`, phản hồi 200 (hồ sơ đầu tiên bị lộ) | Splunk |
| 20:51:00 - 20:51:17 | Quét `/2`, `/3`, `/4` (404), `/5` (200), `/6` (200) | Splunk |
| 20:51:24 - 20:51:37 | Quét lại lượt hai: `/2`, `/3`, `/4` (404), `/5` (200) | Splunk |
| 20:51:40 | Lần chạy theo lịch của mốc 20:50:00, `result_count = 0` (khung 19:50 đến 20:50 chưa có sự kiện nào) | Scheduler log (`_internal`) |
| 20:55:00 | Alert kích hoạt (`result_count = 1`) | Triggered Alerts |
| 20:57:21 | `/ui/students/6` trả 200 lần nữa | Splunk |
| 21:00:00 - 21:20:00 | Rule vẫn khớp nhưng bị Throttle chặn (`suppressed = 1`), không có alert mới | Scheduler log (`_internal`) |

![Chạy lại thủ công đúng SPL của alert, khung 19:55 - 20:55](../images/03-idor-alert-rerun.png)
*Chạy lại thủ công, không phải kết quả từ Triggered Alerts.*

![Scheduler log: 20:55 bắn alert, 21:00 - 21:20 bị Throttle](../images/03-idor-suppressed.png)
*Cột `alert_actions` trống ở mọi dòng; bằng chứng alert bắn là `result_count = 1` với `suppressed = 0` lúc 20:55.*

Tổng cho đợt `vulnerable` (20:50 - 20:58): 11 request, gồm 5 request trả 200 (3 ID khác nhau: 1, 5, 6) và 6 request trả 404 (3 ID khác nhau: 2, 3, 4). Tổng số ID bị thử: 6.

## 4. IOC
- **IP nguồn:** 127.0.0.1 (lab)
- **Endpoint:** GET /ui/students/<số>
- **Dấu hiệu:** cùng một IP, chưa đăng nhập (`user=anonymous`), thử từ 5 ID khác nhau trở lên
- **Mẫu phản hồi:** chuỗi 404 xen kẽ 200 trên các ID liên tiếp

## 5. Ánh xạ MITRE ATT&CK
- **T1190, Exploit Public-Facing Application** (TA0001, Initial Access)

## 6. Phân tích
- Route chi tiết thiếu `@login_required` và không kiểm tra quyền, nên ID tuần tự đoán được.
- Rule đếm số ID bị thử (`ids_tried`), không chỉ đếm 200, vì kẻ tấn công dò cả ID không tồn tại. Trong rule đã lưu, `leaked > 0` cho biết đã có request thành công (dữ liệu thật bị đọc).
- **Rule cải tiến (chưa triển khai):** thêm `leaked_ids` (số ID khác nhau trả 200) để tách "số ID bị lộ" khỏi "số request thành công":

```spl
index=appsec_lab user="anonymous"
| regex path="^/ui/students/\d+$"
| rex field=path "^/ui/students/(?<student_id>\d+)$"
| stats dc(student_id) as ids_tried,
        dc(eval(if(status_code=200, student_id, null()))) as leaked_ids,
        count(eval(status_code=200)) as ok_requests,
        count(eval(status_code=404)) as not_found_requests,
        count(eval(status_code=302)) as redirected
        by ip
| where ids_tried >= 5
```

- **Giới hạn của bản vá:** chỉ chặn người **chưa đăng nhập**. Người đã đăng nhập vẫn xem được sinh viên bất kỳ vì chưa kiểm tra quyền sở hữu.
- **Giới hạn của rule:** chỉ xét `user=anonymous`, bỏ sót IDOR do tài khoản đã đăng nhập.
- **Giới hạn của Throttle:** 60 phút theo `ip` nghĩa là đợt tấn công thứ hai từ cùng IP trong 60 phút không có alert riêng. Analyst cần xem log thô, hoặc rút ngắn Throttle.
- **Độ trễ phát hiện:** khoảng 4 phút (20:50:51 đến 20:55:00). Lần chạy lúc 20:51:40 thuộc mốc lịch 20:50:00 (dispatch trễ 100 giây) và trả 0 kết quả, vì khung tìm kiếm của mốc này kết thúc lúc 20:50:00, trước sự kiện đầu tiên. Lần chạy mốc 20:55:00 (khung 19:55 đến 20:55) mới thấy đủ 6 ID và kích hoạt alert.

## 7. Containment và Remediation
**Ngay lập tức:** chặn IP nguồn; xác định các ID đã bị đọc (`leaked_ids`) để đánh giá dữ liệu lộ.
**Dài hạn:** bắt buộc đăng nhập cho route chi tiết (đã vá); kiểm tra quyền truy cập theo từng bản ghi; dùng định danh khó đoán (UUID); rate limiting.

## 8. Kết quả sau khi vá (`secure-version`)
| | `vulnerable` (20:50 - 20:58) | `secure-version` (20:59 - 21:02) |
|---|---|---|
| `ids_tried` | 6 | 6 |
| `leaked_ids` | 3 | 0 |
| Phản hồi | 200 / 404 | 302 (chuyển về login), 11 request |
| Rule phát hiện | Có (alert 20:55) | Có (truy vấn chạy tay; alert không bắn lại do Throttle) |

*`leaked_ids` lấy từ truy vấn cải tiến chạy tay (chưa triển khai); alert đã lưu chỉ có `leaked` (đếm request).*

## 9. Bài học
Alert tốt không chỉ đếm request thành công mà phải đếm số ID khác nhau bị dò, vì kẻ tấn công thăm dò cả những ID không tồn tại. Throttle giúp giảm nhiễu nhưng tạo điểm mù, nên analyst vẫn cần đối chiếu log thô, và bản vá "bắt buộc đăng nhập" chưa đủ nếu thiếu kiểm tra quyền sở hữu bản ghi.