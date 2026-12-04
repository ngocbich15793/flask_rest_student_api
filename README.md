# Student AppSec Lab

A deliberately vulnerable Flask web application, instrumented with logging and Splunk detection rules, built as a Blue Team / SOC Analyst portfolio project.

Investigation write-ups are written in Vietnamese.

## Pipeline

```
Flask AppSec Lab  ->  Logging middleware  ->  Splunk (Docker)  ->  SPL detection rules  ->  Investigation write-up
(vulnerable /         (JSON log + HEC)        (index appsec_lab)    (scheduled alerts)       (timeline, IOC, MITRE ATT&CK,
 secure-version)                                                                              containment)
```

## Stack
- Flask + PostgreSQL + SB Admin 2 UI + Docker
- Splunk Enterprise (Docker), HTTP Event Collector (HEC)

## Branches

| Branch | Purpose |
|--------|---------|
| `main` | Base code with auth system, logging middleware (JSON log + Splunk HEC) and investigation write-ups |
| `vulnerable` | Intentional SQLi, XSS, IDOR, plaintext passwords |
| `secure-version` | Patched (bcrypt, parameterized queries, output escaping, login required on student detail) |

## Vulnerabilities Covered (OWASP Top 10 2021)
- A01: IDOR - unauthenticated access to student detail
- A03: SQL Injection - raw f-string query in search endpoint
- A03: Stored XSS - unsanitized name field rendered with `| safe`
- A07: Broken Auth - plaintext password storage

## Detection Coverage

| Attack | Detection | Severity | Write-up |
|--------|-----------|----------|----------|
| Brute-force login | Splunk alert: 5+ failed logins (401) per minute from one IP | Medium | [01](./docs/writeups/01-brute-force.md) |
| SQL injection | Splunk alert: SQL keywords in `/api/students/search` query string | High | [02](./docs/writeups/02-sql-injection.md) |
| IDOR enumeration | Splunk alert: 5+ distinct student IDs requested by an anonymous user | High | [03](./docs/writeups/03-idor.md) |
| Stored XSS | **No rule (detection gap)**: the payload is in the POST body, which the middleware does not log | High | [04](./docs/writeups/04-xss.md) |

All alerts run on a `*/5 * * * *` cron schedule over a 60-minute window.

## Known Limitations
- The logging middleware does not log POST bodies, so form-based payloads (XSS) and attempted usernames (brute-force) are not visible.
- The IDOR rule only covers anonymous users; logged-in users can still view any student (no ownership check).
- Slow brute-force (below the per-minute threshold) is not detected (proposed rule not implemented).
- `SECRET_KEY` in `config.py` is a hard-coded development value, for lab use only.

## Running the Lab

Prerequisites: Docker Desktop, Python, PowerShell (Windows).

1. Create `.env` from `.env.example` and fill in your own values (never commit `.env`):
   ```
   SPLUNK_HEC_URL=https://localhost:8088/services/collector
   SPLUNK_HEC_TOKEN=<your_hec_token>
   ```
2. Choose a branch:
   ```
   git checkout vulnerable
   ```
   or `secure-version` / `main`.
3. Start the database:
   ```
   docker compose up -d db
   ```
4. Activate the virtual environment and run the app:
   ```
   .venv\Scripts\activate
   python run.py
   ```
   The app runs at http://localhost:5000.

## Splunk Setup (Docker)

```
docker run -d -p 8001:8000 -p 8088:8088 -p 9997:9997 \
  -e SPLUNK_GENERAL_TERMS=--accept-sgt-current-at-splunk-com \
  -e SPLUNK_START_ARGS=--accept-license \
  -e SPLUNK_PASSWORD="<your_splunk_password>" \
  --name splunk splunk/splunk:latest
```

- Splunk Web: http://localhost:8001
- Create an index named `appsec_lab`.
- Enable HEC (Settings > Data inputs > HTTP Event Collector), create a token that writes to `appsec_lab`, and put it in `.env`.
- HEC uses HTTPS with a self-signed certificate, so the middleware sends with `verify=False` (lab only).
- Then create the saved searches described in the write-ups as scheduled alerts.

## See Also
- [SECURITY.md](./SECURITY.md) - full vulnerability report
- [VULNERABILITIES.md](./VULNERABILITIES.md)