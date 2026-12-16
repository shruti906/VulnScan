from conftest import fake_response
from scanner import headers, injection, ports
from scanner.findings import finding, sort_findings, summarize
from scanner import http as scanner_http

import pytest


def titles(findings):
    return [f["title"] for f in findings]


# ---------- scoring rules ----------

def test_sort_puts_critical_first():
    fs = [finding("x", "low", "Low", "-", "", ""), finding("x", "crit", "Critical", "-", "", ""),
          finding("x", "info", "Info", "-", "", ""), finding("x", "high", "High", "-", "", "")]
    assert titles(sort_findings(fs)) == ["crit", "high", "low", "info"]


def test_summary_score_and_grade():
    fs = [finding("x", "a", "High", "-", "", ""), finding("x", "b", "Medium", "-", "", "")]
    s = summarize(fs)
    assert s["score"] == 72 and s["grade"] == "C"
    assert s["counts"]["High"] == 1 and s["counts"]["Critical"] == 0


def test_score_never_negative():
    s = summarize([finding("x", str(i), "Critical", "-", "", "") for i in range(5)])
    assert s["score"] == 0 and s["grade"] == "F"


def test_unknown_severity_rejected():
    with pytest.raises(ValueError):
        finding("x", "t", "Severe", "-", "", "")


# ---------- headers ----------

GOOD_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}


def test_hardened_site_has_no_header_findings(monkeypatch):
    monkeypatch.setattr(headers, "safe_get", lambda url, **kw: fake_response(headers=GOOD_HEADERS))
    assert headers.check_headers("https://app.test/") == []


def test_bare_site_reports_missing_headers(monkeypatch):
    monkeypatch.setattr(headers, "safe_get",
                        lambda url, **kw: fake_response(headers={"X-Powered-By": "Express", "Server": "nginx/1.18.0"}))
    t = titles(headers.check_headers("https://app.test/"))
    assert "No Content-Security-Policy" in t
    assert "No Strict-Transport-Security (HSTS)" in t
    assert "Page can be framed (clickjacking)" in t
    assert "X-Powered-By reveals the framework" in t
    assert "Server header reveals a version" in t


def test_hsts_not_judged_on_plain_http(monkeypatch):
    monkeypatch.setattr(headers, "safe_get", lambda url, **kw: fake_response(url="http://app.test/"))
    assert not any("HSTS" in t for t in titles(headers.check_headers("http://app.test/")))


def test_weak_csp_and_short_hsts(monkeypatch):
    h = {**GOOD_HEADERS, "Content-Security-Policy": "script-src 'self' 'unsafe-inline'; frame-ancestors 'none'",
         "Strict-Transport-Security": "max-age=600"}
    monkeypatch.setattr(headers, "safe_get", lambda url, **kw: fake_response(headers=h))
    t = titles(headers.check_headers("https://app.test/"))
    assert "CSP allows 'unsafe-inline'" in t
    assert "HSTS max-age is too short" in t


def test_session_cookie_without_httponly_is_high(monkeypatch):
    h = {**GOOD_HEADERS, "Set-Cookie": "session_id=abc; Path=/"}
    monkeypatch.setattr(headers, "safe_get", lambda url, **kw: fake_response(headers=h))
    fs = {f["title"]: f for f in headers.check_headers("https://app.test/")}
    assert fs["Cookie 'session_id' readable by JavaScript (no HttpOnly)"]["severity"] == "High"
    assert "Cookie 'session_id' missing Secure flag" in fs
    assert "Cookie 'session_id' has no SameSite attribute" in fs


def test_safe_cookie_is_clean(monkeypatch):
    h = {**GOOD_HEADERS, "Set-Cookie": "theme=dark; Secure; HttpOnly; SameSite=Lax"}
    monkeypatch.setattr(headers, "safe_get", lambda url, **kw: fake_response(headers=h))
    assert headers.check_headers("https://app.test/") == []


def test_cors_wildcard_is_low(monkeypatch):
    h = {**GOOD_HEADERS, "Access-Control-Allow-Origin": "*"}
    monkeypatch.setattr(headers, "safe_get", lambda url, **kw: fake_response(headers=h))
    [f] = headers.check_headers("https://app.test/")
    assert f["check"] == "cors" and f["severity"] == "Low"


def test_cors_reflecting_origin_with_credentials_is_high(monkeypatch):
    def fake(url, headers=None):
        return fake_response(headers={**GOOD_HEADERS, "Access-Control-Allow-Origin": headers["Origin"],
                                      "Access-Control-Allow-Credentials": "true"})
    monkeypatch.setattr(headers, "safe_get", fake)
    [f] = headers.check_headers("https://app.test/")
    assert f["severity"] == "High" and "with credentials" in f["title"]


# ---------- redirects must respect the allowlist ----------

def test_redirect_to_other_host_is_blocked(monkeypatch):
    monkeypatch.setattr(scanner_http.requests, "get",
                        lambda url, **kw: fake_response(status=302, headers={"Location": "https://evil.example/"}))
    with pytest.raises(scanner_http.RedirectBlocked):
        scanner_http.safe_get("https://app.test/")


def test_redirect_within_allowlist_is_followed(monkeypatch):
    def fake_get(url, **kw):
        if url == "https://app.test/":
            return fake_response(status=301, headers={"Location": "/home"})
        return fake_response(url=url, text="home page")
    monkeypatch.setattr(scanner_http.requests, "get", fake_get)
    assert scanner_http.safe_get("https://app.test/").text == "home page"


# ---------- injection ----------

def vulnerable_app(url, **kw):
    """Pretend PHP app: prints a MySQL error on quotes and echoes 'q' unescaped."""
    from urllib.parse import parse_qs, urlparse
    q = parse_qs(urlparse(url).query)
    body = ""
    if "'" in q.get("id", [""])[0]:
        body += "You have an error in your SQL syntax near ''"
    body += "Results for " + q.get("q", [""])[0]
    return fake_response(url=url, text=body)


def test_injection_finds_sqli_and_xss(monkeypatch):
    monkeypatch.setattr(injection, "safe_get", vulnerable_app)
    fs = {f["title"]: f for f in injection.check_injection("http://app.test/p?id=1&q=shoes")}
    assert fs["SQL injection in parameter 'id'"]["severity"] == "Critical"
    assert fs["Reflected XSS in parameter 'q'"]["severity"] == "High"
    assert "SQL injection in parameter 'q'" not in fs


def test_escaped_output_is_not_xss(monkeypatch):
    import html
    monkeypatch.setattr(injection, "safe_get",
                        lambda url, **kw: fake_response(text=html.escape(vulnerable_app(url).text)))
    assert not any(f["check"] == "xss" for f in injection.check_injection("http://app.test/p?q=a"))


def test_sql_error_already_on_page_is_not_reported(monkeypatch):
    monkeypatch.setattr(injection, "safe_get",
                        lambda url, **kw: fake_response(text="Warning: mysql deprecated"))
    assert injection.check_injection("http://app.test/p?id=1") == []


def test_no_params_gives_info(monkeypatch):
    fs = injection.check_injection("http://app.test/")
    assert len(fs) == 1 and fs[0]["severity"] == "Info"


# ---------- ports ----------

def test_open_redis_on_public_host_is_critical(monkeypatch):
    monkeypatch.setattr(ports, "_probe", lambda host, port: port in (6379, 22))
    monkeypatch.setattr(ports, "is_local_host", lambda host: False)
    fs = {f["title"]: f["severity"] for f in ports.check_ports("https://app.test/")}
    assert fs == {"Port 22 open to the internet (SSH)": "Info",
                  "Port 6379 open to the internet (Redis)": "Critical"}


def test_open_port_on_localhost_is_only_info(monkeypatch):
    monkeypatch.setattr(ports, "_probe", lambda host, port: port == 6379)
    monkeypatch.setattr(ports, "is_local_host", lambda host: True)
    [f] = ports.check_ports("http://localhost:5000/")
    assert f["severity"] == "Info"
