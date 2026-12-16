"""Basic error-based SQL injection + reflected XSS on query parameters.

HONEST LIMITS: only tests parameters already in the URL (?id=1), only GET,
only error-based SQLi (blind/time-based is missed) and only reflected XSS
(stored/DOM XSS is missed). A clean result does NOT mean the app is safe.
"""
import secrets
from urllib.parse import parse_qsl, urlencode, urlparse

from .findings import A03, finding
from .http import safe_get

SQL_ERRORS = [
    "you have an error in your sql syntax",      # MySQL / MariaDB
    "warning: mysql", "mysqli_", "mysql_fetch",
    "unclosed quotation mark",                    # MS SQL Server
    "quoted string not properly terminated",      # Oracle
    "syntax error at or near",                    # PostgreSQL
    "pg_query()",
    "sqlite3.operationalerror", "sqlite_error",   # SQLite
    "sqlstate[",                                  # PHP PDO
]
SQLI_PAYLOADS = ["'", '"', "1' AND '1'='2"]


def _with_param(url, name, value):
    p = urlparse(url)
    q = [(k, value if k == name else v) for k, v in parse_qsl(p.query, keep_blank_values=True)]
    return p._replace(query=urlencode(q)).geturl()


def _sql_errors(text):
    low = text.lower()
    return {e for e in SQL_ERRORS if e in low}


def check_injection(url):
    params = [k for k, _ in parse_qsl(urlparse(url).query, keep_blank_values=True)]
    if not params:
        return [finding("injection", "Injection tests skipped (no query parameters)", "Info", A03,
                        "SQLi/XSS probes need a URL like /page?id=1 to have something to inject into.",
                        "Re-scan a page that takes parameters, e.g. a search or product URL.")]

    # Baseline: errors already on the normal page must not count as injection (fewer false positives).
    baseline_errors = _sql_errors(safe_get(url).text)
    findings = []
    for name in dict.fromkeys(params):  # unique, keep order
        for payload in SQLI_PAYLOADS:
            new_errors = _sql_errors(safe_get(_with_param(url, name, payload)).text) - baseline_errors
            if new_errors:
                findings.append(finding("sqli", f"SQL injection in parameter '{name}'", "Critical", A03,
                                        f"Payload {payload!r} produced a database error ({sorted(new_errors)[0]!r}). "
                                        "The input is being pasted into a SQL query.",
                                        "Use parameterised queries / an ORM; never build SQL with string concatenation. "
                                        "Also hide DB errors from users."))
                break

        marker = f"vs{secrets.token_hex(4)}"
        probe = f'"><{marker}>'
        if f"<{marker}>" in safe_get(_with_param(url, name, probe)).text:
            findings.append(finding("xss", f"Reflected XSS in parameter '{name}'", "High", A03,
                                    f"Sent {probe!r} and it came back unescaped, so a <script> would run in the victim's browser.",
                                    "HTML-escape all output (use your template engine's auto-escaping) and add a strict CSP."))
    return findings
