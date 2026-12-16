# VulnScan

A small web vulnerability scanner I built to check my own apps. It looks at security headers, cookies, TLS, exposed ports and basic SQL injection / reflected XSS, maps every finding to the **OWASP Top 10 (2021)**, scores the target **0–100 (grade A–F)** and saves each report so it can be downloaded as JSON.

**Stack:** FastAPI · SQLite · PyJWT · React (Vite) · pytest · GitHub Actions

```
vulnscan/
├── backend/
│   ├── main.py              API routes: login, scan, history, report
│   ├── auth.py              JWT login + brute-force limit on /auth/login
│   ├── config.py            env settings + the scan allowlist
│   ├── db.py                SQLite storage (one connection per call)
│   ├── scanner/
│   │   ├── findings.py      finding shape, severity rules, score & grade
│   │   ├── http.py          safe_get(): redirects must stay inside the allowlist
│   │   ├── headers.py       security headers, cookie flags, CORS
│   │   ├── tls.py           HTTPS, certificate trust/expiry, TLS version
│   │   ├── ports.py         risky open TCP ports
│   │   └── injection.py     error-based SQLi + reflected XSS
│   ├── demo/vulnerable_app.py   local vulnerable target (+ --fixed mode)
│   └── tests/               34 pytest tests, no network needed
├── frontend/                React dashboard (login, scan, filters, history, JSON download)
├── docs/                    sample before/after reports + Peblo Sync hardening notes
└── .github/workflows/ci.yml pytest on Python 3.11–3.13 + frontend build
```

## How it works

```mermaid
sequenceDiagram
    participant U as React dashboard
    participant A as FastAPI
    participant T as Target app
    U->>A: POST /auth/login
    A-->>U: JWT (1 hour)
    U->>A: POST /scan {url} + Bearer JWT
    A->>A: scheme check + allowlist check
    A->>T: headers / TLS / ports / injection checks
    A->>A: sort Critical→Info, score, save to SQLite
    A-->>U: report {summary, findings}
```

Every finding has the same shape, so the dashboard does not care which check made it:

```json
{"check": "headers", "title": "No Content-Security-Policy", "severity": "Medium",
 "owasp": "A05:2021 Security Misconfiguration",
 "detail": "Without a CSP the browser will run any injected <script>...",
 "fix": "Send a CSP such as \"default-src 'self'; frame-ancestors 'none'\" (Express: helmet())."}
```

## Run it

**Backend** (Python 3.11+)

```powershell
cd backend
python -m venv .venv
.venv\Scripts\activate            # macOS/Linux: source .venv/bin/activate
pip install -r requirements-dev.txt
copy .env.example .env            # then set VULNSCAN_PASSWORD and JWT_SECRET
uvicorn main:app --port 8000
```

API docs: http://localhost:8000/docs (click **Authorize** and paste the token from `/auth/login`).

**Frontend**

```powershell
cd frontend
npm install
npm run dev                       # http://localhost:5173
```

**Tests**

```powershell
cd backend
pytest -v
```

### Try it without touching anyone's site

```powershell
cd backend
python demo/vulnerable_app.py            # deliberately vulnerable, 127.0.0.1:5001
python demo/vulnerable_app.py --fixed    # same app, everything fixed
```

Scan `http://127.0.0.1:5001/products?id=1&q=shoes`. Vulnerable mode gets **F (0/100)** with a Critical SQL injection and a High reflected XSS. Fixed mode gets **A (100/100)**. Both reports are in [docs/sample-reports](docs/sample-reports).

### Real result: my Peblo Sync backend

Scan → added `helmet` + `express-rate-limit` + restricted CORS → rescan: **B (83) → A (100)**, and the 31st request per minute now gets `429`. Details and diff: [docs/peblo-sync-hardening.md](docs/peblo-sync-hardening.md).

### Scanning a deployed app

Only hosts on the allowlist can be scanned (`localhost`, `127.0.0.1`, `testphp.vulnweb.com` are built in). To add your own, put this in `backend/.env`:

```
ALLOWED_HOSTS=your-app.vercel.app
```

## Why each check matters

**Security headers**: Headers are free defences that tell the browser how to behave. Without a CSP, any XSS bug can run whatever script it wants, and without HSTS or `X-Frame-Options` users can be downgraded to HTTP or tricked through clickjacking. Most frameworks leave them off by default, so this is usually the first thing you find on a real app.

**Cookie flags**: The session cookie *is* the login. `HttpOnly` stops JavaScript (and XSS) from reading it, `Secure` keeps it off plain HTTP, and `SameSite` stops it being sent with cross-site requests (CSRF). A session cookie with no `HttpOnly` is rated **High** because it turns any XSS into account takeover.

**CORS**: VulnScan sends a fake `Origin` header. If the server echoes it back, any website can read the API's responses, and that is High if credentials are allowed too. `*` is Low. It is fine for public data, but it let any site burn my Peblo Sync AI quota.

**TLS / HTTPS**: Without HTTPS, anyone on the same network can read and change passwords, tokens and pages. An expired or untrusted certificate teaches users to click through warnings, and TLS 1.0/1.1 have known attacks. The check warns at 30 days left because that is when auto-renewal should already have run.

**Open ports**: Every open port is attack surface. Redis (6379) and MongoDB (27017) are **Critical** because they often run with no password, so an exposed instance means anyone can dump or wipe the data. Databases, RDP and Telnet should never be reachable from the internet. On `localhost` these are only Info, because nobody else can reach them.

**SQL injection**: If user input is pasted into a SQL query, an attacker can read the whole database, bypass login, or delete data. VulnScan sends quote payloads and looks for database error messages that were *not* already on the normal page. That baseline comparison cuts down false positives. The fix is parameterised queries.

**Reflected XSS**: If a parameter comes back in the HTML unescaped, an attacker can send a victim a link that runs their script on your domain, with access to the victim's session. VulnScan sends a random `"><vsXXXX>` marker and flags it only if it comes back unescaped. The fix is output escaping plus a strict CSP.

## Severity rules (mine)

| Severity | Meaning | Examples | Score penalty |
|---|---|---|---|
| Critical | Exploitable now, data at risk | SQLi, exposed Redis/MongoDB/Elasticsearch | −40 |
| High | Easy to exploit, or breaks transport security | Reflected XSS, no HTTPS, bad cert, TLS ≤ 1.1, exposed DB/RDP/FTP, JS-readable session cookie | −20 |
| Medium | Missing defence that makes other bugs worse | No CSP, no HSTS, clickjacking, JS-readable cookie, CORS reflects any origin | −8 |
| Low | Hardening / information leak | nosniff, Referrer-Policy, X-Powered-By, server version, Secure/SameSite, CORS `*` | −3 |
| Info | Good to know | SSH open, local HTTP, skipped checks | 0 |

Score = 100 − penalties (minimum 0). Grade: A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, F below that.

Context changes severity. HSTS is only checked on HTTPS, because browsers ignore it on HTTP. Missing HTTPS on `localhost` is Info, not High. Open ports on loopback are Info. `X-Frame-Options` is not required when the CSP already has `frame-ancestors`.

## Security of the scanner itself

- **Allowlist**: a scanner is a weapon if anyone can point it anywhere. Only hosts I own (configured by env var) can be scanned, and only `http`/`https` URLs are accepted.
- **Redirects stay inside the allowlist**: `safe_get()` follows redirects by hand and stops if one points to a host that is not allowed. Otherwise an allowed site could bounce the scanner to someone else's.
- **JWT auth**: `POST /auth/login` returns a 1-hour HS256 token. The algorithm is pinned when decoding, so `alg: none` and other algorithm tricks are rejected. Credentials are compared with `hmac.compare_digest`, which takes the same time either way and so leaks nothing through timing. After 5 failed logins in 5 minutes, that IP gets `429`.
- **Per-user history**: scans are stored with their owner, and `/scans/{id}` returns 404 for scans that belong to someone else.
- **No secrets in git**: everything comes from `.env`, and `.env` is gitignored. If `JWT_SECRET` is unset, a random secret is generated, so tokens simply stop working after a restart.

## Honest limits

- SQLi and XSS checks only test **query parameters already in the URL** (e.g. `?id=1`), only with GET, only **error-based** SQLi (blind and time-based are missed) and only **reflected** XSS (stored and DOM XSS are missed). A clean result does not mean the app is safe.
- No crawling: it scans exactly the URL you give it.
- The TLS check sees the *best* protocol the server offers. It cannot tell whether TLS 1.0 is *also* still enabled.
- The port check covers 10 well-known ports, not a full nmap scan.
- It does not test rate limiting, auth logic, or access control (IDOR). Those need a logged-in, app-aware tester.
- `testphp.vulnweb.com` is on the allowlist for practice, but it was unreachable from my network when I tested. The bundled `demo/vulnerable_app.py` covers the same SQLi/XSS cases offline.
- It is **not a replacement for OWASP ZAP or Burp**. I use ZAP as well and compare the results.

## Interview notes

- **What does HSTS do?** It tells the browser "only ever talk to me over HTTPS for the next N seconds". After the first visit the browser upgrades `http://` itself, which blocks SSL-stripping on hostile Wi-Fi. `includeSubDomains` covers subdomains, and `preload` ships the rule inside the browser.
- **How do you find and fix SQL injection?** Find it: send characters that break SQL syntax (`'`, `"`) and watch for DB errors, changed results (boolean-based) or delays (time-based). Fix it: parameterised queries or an ORM so input is never parsed as SQL, plus least-privilege DB users and no raw errors shown to users.
- **Why the allowlist?** Scanning a site without permission can be illegal and looks like an attack. The allowlist makes misuse hard by design, including through redirects.
- **Why is an open 6379 risky?** Redis has no auth by default and trusts whoever connects. An attacker can read or delete all keys, and with `CONFIG SET dir/dbfilename` can write files such as SSH `authorized_keys` or cron jobs, which leads to remote code execution. Bind it to `127.0.0.1` or a private network, require a password, and firewall it.
