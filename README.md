@'
# Student AppSec Lab

A deliberately vulnerable Flask web application for Blue Team portfolio demonstration.

## Branches

| Branch | Purpose |
|--------|---------|
| `main` | Clean base code with auth system |
| `vulnerable` | 4 OWASP vulnerabilities intentionally injected — pentest target |
| `secure-version` | All vulnerabilities patched (tag: v1.0-secure) |

## Security Coverage (OWASP Top 10 2021)
- A01: IDOR
- A03: SQL Injection + Stored XSS
- A07: Broken Authentication

## Stack
- Flask + PostgreSQL + SB Admin 2 + Docker

## See Also
- [SECURITY.md](./SECURITY.md) on branch `secure-version`
'@ | Out-File -FilePath "README.md" -Encoding utf8