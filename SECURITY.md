@'
# Security Report — Student AppSec Lab

## Vulnerabilities Identified & Patched

| ID | Vulnerability | Location | OWASP 2021 | Status |
|----|--------------|----------|------------|--------|
| V1 | SQL Injection | GET /api/students/search | A03 | Patched |
| V2 | Stored XSS | list.html - name field | A03 | Patched |
| V3 | IDOR | GET /ui/students/<id> | A01 | Patched |
| V4 | Broken Auth (plaintext password) | auth.py register/login | A07 | Patched |

## Pentest Evidence (branch: vulnerable)
- sqlmap: confirmed PostgreSQL stacked queries + UNION, dumped user table (plaintext credentials)
- XSS: `<script>alert(1)</script>` executed in browser via name field
- IDOR: `/ui/students/1` accessible without authentication
- Broken Auth: password `anh123@` recovered in plaintext from DB

## Fixes Applied (branch: secure-version)
- V1: Parameterized query via SQLAlchemy `text()` with bound params
- V2: Removed `| safe` filter, Jinja2 auto-escape enabled
- V3: Added `@login_required` decorator to detail route
- V4: Passwords hashed with flask-bcrypt before storage

## Tools Used
- sqlmap — SQL injection exploitation
- Burp Suite — XSS and IDOR manual testing
- flask-bcrypt — password hashing remediation
'@ | Out-File -FilePath "SECURITY.md" -Encoding utf8