@'
# Student AppSec Lab

A deliberately vulnerable Flask web application built for security research and Blue Team portfolio demonstration.

## Stack
- Flask + PostgreSQL + SB Admin 2 UI + Docker

## Branches

| Branch | Purpose |
|--------|---------|
| `main` | Clean code with auth system |
| `vulnerable` | 4 known vulnerabilities, pentest target |
| `secure-version` | All vulnerabilities patched |

## Vulnerabilities Covered (OWASP Top 10 2021)
- A01: IDOR — unauthenticated access to student detail
- A03: SQL Injection — raw f-string query in search endpoint
- A03: Stored XSS — unsanitized name field rendered with | safe
- A07: Broken Auth — plaintext password storage

## Running the Lab

### Vulnerable version
git checkout vulnerable
docker compose up --build -d

### Secure version

git checkout secure-version
docker compose up --build -d

## Pentest Tools Used
- sqlmap
- Burp Suite
- flask-bcrypt

## See Also
- [SECURITY.md](./SECURITY.md) — full vulnerability report
'@ | Out-File -FilePath "README.md" -Encoding utf8

