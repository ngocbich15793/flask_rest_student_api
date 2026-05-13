# Vulnerability Report — Student AppSec Lab

## 1. SQL Injection (SQLi)
- **Endpoint:** `GET /api/students/search?q=`
- **Type:** In-band SQLi
- **OWASP:** A03:2021 Injection
- **Payload example:** `' OR '1'='1`
- **Root cause:** Raw string concatenation in SQL query

## 2. Cross-Site Scripting (XSS)
- **Endpoint:** `GET /ui/students` (list page)
- **Type:** Stored XSS
- **OWASP:** A03:2021 Injection
- **Payload example:** `<script>alert('XSS')</script>` trong field name
- **Root cause:** Jinja2 `| safe` filter tắt auto-escape

## 3. Insecure Direct Object Reference (IDOR)
- **Endpoint:** `GET /ui/students/<id>`
- **Type:** IDOR
- **OWASP:** A01:2021 Broken Access Control
- **Payload example:** Truy cập `/ui/students/1` không cần login
- **Root cause:** Không kiểm tra session trước khi trả data

## 4. Broken Authentication — Plaintext Password
- **Endpoint:** `POST /ui/register`, `POST /ui/login`
- **Type:** Broken Authentication
- **OWASP:** A07:2021 Identification and Authentication Failures
- **Root cause:** Password lưu plaintext trong DB, không dùng bcrypt/argon2