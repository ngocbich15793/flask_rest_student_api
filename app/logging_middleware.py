# app/logging_middleware.py
import os
import json
import time
import requests
from flask import request, g
from flask import session

SPLUNK_HEC_URL = os.environ.get("SPLUNK_HEC_URL")
SPLUNK_HEC_TOKEN = os.environ.get("SPLUNK_HEC_TOKEN")

def register_logging(app):
    @app.before_request
    def start_timer():
        # TODO: lưu thời điểm bắt đầu request vào g (Flask's request-local storage)
        # Vì sao cần thời điểm bắt đầu? Để tính thời gian xử lý nếu muốn mở rộng sau.
        
        if 'timer' not in g:
            g.timer = time.time()  # lưu thời điểm bắt đầu request


    @app.after_request
    def log_request(response):
        # TODO 1: thu thập dữ liệu cần ghi log
        #   - IP người gửi: request.remote_addr
        #   - method: request.method
        #   - path: request.path
        #   - query string: request.query_string (lưu ý decode về string)
        #   - status code: response.status_code
        # Gợi ý: gom tất cả vào 1 dict tên "event_data"

        event_data = {
            "ip": request.remote_addr,
            "user": session.get("username", "anonymous"),
            "method": request.method,
            "path": request.path,
            "query_string": request.query_string.decode(),
            "status_code": response.status_code
        }

        # TODO 2: ghi event_data ra file logs/access.log dạng JSON Lines
        #   - Mỗi dòng 1 JSON object, dùng json.dumps(event_data)
        #   - Mở file ở chế độ append ("a"), nhớ đóng file hoặc dùng "with open(...)"

        os.makedirs("logs", exist_ok=True)
        with open("logs/access.log", "a") as f:
            f.write(json.dumps(event_data) + "\n")

        # TODO 3: gọi hàm send_to_splunk(event_data) ở dưới
        send_to_splunk(event_data)

        return response

def send_to_splunk(event_data):
    if not SPLUNK_HEC_URL or not SPLUNK_HEC_TOKEN:
        return  # chưa cấu hình thì bỏ qua, không làm sập app

    headers = {
        # TODO: điền đúng định dạng header Authorization theo tài liệu Splunk HEC
        # Dạng: "Splunk <token>"
        "Authorization": f"Splunk {SPLUNK_HEC_TOKEN}",
        "Content-Type": "application/json"
    }
    payload = {
        # TODO: Splunk HEC yêu cầu body dạng {"event": ...}
        # Đọc kỹ "Format events" trong docs Splunk để biết đúng cấu trúc
        "event": event_data
    }

    try:
        # TODO: dùng requests.post(...) gửi payload lên SPLUNK_HEC_URL
        # Nhớ: timeout ngắn (ví dụ timeout=2), để tránh treo app nếu Splunk không phản hồi
        response = requests.post(SPLUNK_HEC_URL, headers=headers, json=payload, timeout=2, verify=False)
        response.raise_for_status()  # Gây lỗi nếu có lỗi HTTP
        print(f"[Splunk] Log sent successfully: {response.status_code}")
    except requests.exceptions.RequestException as e:
        print(f"[Splunk] Failed to send log: {e}")