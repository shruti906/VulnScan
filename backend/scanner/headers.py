"""Security headers, cookie flags and CORS.

Looks at ONE response from the target (sent with a fake Origin header) and
reports what the browser is not being told to do. Cheap, safe (a single GET)
and catches the most common misconfigurations in Express / Flask / Vercel apps.
"""
import re

from .findings import A01, A02, A05, finding
from .http import safe_get, set_cookie_headers

SIX_MONTHS = 15_552_000  # seconds; HSTS preload lists want >= 1 year, 6 months is my floor
SESSION_LIKE = re.compile(r"sess|token|auth|jwt|sid", re.I)
PROBE_ORIGIN = "https://vulnscan-cors-probe.example"  # fake origin to see if CORS trusts anyone


def _cors_checks(h):
    acao = h.get("Access-Control-Allow-Origin")
    creds = h.get("Access-Control-Allow-Credentials", "").lower() == "true"
    if acao == PROBE_ORIGIN:
        return [finding("cors", "CORS trusts any origin it is sent" + (" (with credentials)" if creds else ""),
                        "High" if creds else "Medium", A01,
                        "The server echoed back a random Origin, so any website can read responses" +
                        (" using the victim's cookies - their private data leaks." if creds else "."),
                        "Allow only your own frontend origins (Express: cors({ origin: ['https://your-app.com'] })).")]
    if acao == "*":
        return [finding("cors", "CORS allows every website (*)", "Low", A01,
                        "Any site can call this endpoint from a visitor's browser and read the result. "
                        "Fine for public data, risky for private or paid APIs.",
                        "Restrict Access-Control-Allow-Origin to your own frontend origin(s).")]
    return []


def _csp_checks(csp):
    if not csp:
        return [finding("headers", "No Content-Security-Policy", "Medium", A05,
                        "Without a CSP the browser will run any injected <script>, so one XSS bug = full account takeover.",
                        "Send a CSP such as \"default-src 'self'; frame-ancestors 'none'\" (Express: helmet()).")]
    weak = [kw for kw in ("'unsafe-inline'", "'unsafe-eval'") if kw in csp]
    if weak:
        return [finding("headers", "CSP allows " + " and ".join(weak), "Low", A05,
                        f"The policy exists but {', '.join(weak)} lets inline/eval'd scripts run, which is what XSS payloads use.",
                        "Remove unsafe-inline/unsafe-eval; use nonces or hashes for the scripts you need.")]
    return []


def _hsts_checks(hsts):
    if not hsts:
        return [finding("headers", "No Strict-Transport-Security (HSTS)", "Medium", A02,
                        "A user typing the domain can be downgraded to HTTP on hostile Wi-Fi (SSL stripping).",
                        "Send Strict-Transport-Security: max-age=31536000; includeSubDomains")]
    m = re.search(r"max-age=(\d+)", hsts, re.I)
    if not m or int(m.group(1)) < SIX_MONTHS:
        return [finding("headers", "HSTS max-age is too short", "Low", A02,
                        f"Current value '{hsts}'. A short max-age means browsers forget to force HTTPS quickly.",
                        "Use max-age of at least 15552000 (6 months), ideally 31536000.")]
    return []


def _cookie_checks(raw_cookie, is_https):
    parts = [p.strip() for p in raw_cookie.split(";")]
    name = parts[0].split("=", 1)[0]
    attrs = {p.split("=", 1)[0].lower() for p in parts[1:]}
    out = []
    if "httponly" not in attrs:
        session = bool(SESSION_LIKE.search(name))
        out.append(finding("cookies", f"Cookie '{name}' readable by JavaScript (no HttpOnly)",
                           "High" if session else "Medium", A05,
                           "Looks like a session/auth cookie - any XSS can steal it and hijack the login."
                           if session else "Any script on the page, including injected ones, can read this cookie.",
                           "Set the HttpOnly flag on the cookie."))
    if "secure" not in attrs:
        out.append(finding("cookies", f"Cookie '{name}' missing Secure flag", "Low", A02,
                           "The cookie can be sent over plain HTTP and sniffed." +
                           ("" if is_https else " (Site is on HTTP, so it cannot be set yet - fix HTTPS first.)"),
                           "Set the Secure flag (and serve the site over HTTPS)."))
    if "samesite" not in attrs:
        out.append(finding("cookies", f"Cookie '{name}' has no SameSite attribute", "Low", A01,
                           "Without SameSite the cookie is attached to cross-site requests, which enables CSRF.",
                           "Set SameSite=Lax (or Strict for auth cookies)."))
    return out


def check_headers(url):
    r = safe_get(url, headers={"Origin": PROBE_ORIGIN})
    h = r.headers  # case-insensitive dict
    is_https = r.url.lower().startswith("https://")
    csp = h.get("Content-Security-Policy", "")
    findings = []

    findings += _csp_checks(csp)
    if is_https:  # HSTS is ignored by browsers on plain HTTP, so only judge it on HTTPS
        findings += _hsts_checks(h.get("Strict-Transport-Security"))

    if "X-Frame-Options" not in h and "frame-ancestors" not in csp:
        findings.append(finding("headers", "Page can be framed (clickjacking)", "Medium", A05,
                                "Another site can load this page in an invisible iframe and trick users into clicking buttons.",
                                "Send X-Frame-Options: DENY or CSP frame-ancestors 'none'."))
    if h.get("X-Content-Type-Options", "").lower() != "nosniff":
        findings.append(finding("headers", "No X-Content-Type-Options: nosniff", "Low", A05,
                                "Browsers may 'sniff' an uploaded file as HTML/JS and execute it.",
                                "Send X-Content-Type-Options: nosniff"))
    if "Referrer-Policy" not in h:
        findings.append(finding("headers", "No Referrer-Policy", "Low", A05,
                                "Full URLs (which can contain tokens or IDs) leak to other sites in the Referer header.",
                                "Send Referrer-Policy: strict-origin-when-cross-origin (or no-referrer)."))
    if "X-Powered-By" in h:
        findings.append(finding("headers", "X-Powered-By reveals the framework", "Low", A05,
                                f"Server says: {h['X-Powered-By']}. Attackers use this to pick known exploits.",
                                "Express: app.disable('x-powered-by') or use helmet()."))
    server = h.get("Server", "")
    if re.search(r"\d", server):
        findings.append(finding("headers", "Server header reveals a version", "Low", A05,
                                f"Server says: {server}. Exact versions map directly to CVE lists.",
                                "Hide the version (nginx: server_tokens off; Apache: ServerTokens Prod)."))

    for raw_cookie in set_cookie_headers(r):
        findings += _cookie_checks(raw_cookie, is_https)
    findings += _cors_checks(h)
    return findings
