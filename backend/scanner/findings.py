"""Shared shape for every finding + my severity / scoring rules.

Every check returns a list of dicts built by `finding()`, so the API and the
dashboard never need to know which check produced what.

Severity rules (VulnScan's own, not copied from any tool):
  Critical - directly exploitable and data is at risk right now
             (error-based SQL injection, Redis/MongoDB/Elasticsearch exposed).
  High     - exploitable with little effort or breaks transport security
             (reflected XSS, no HTTPS on a public site, expired/invalid cert,
             old TLS, internet-facing database / RDP / Telnet / FTP).
  Medium   - missing defence-in-depth that makes other bugs worse
             (no CSP, no HSTS, clickjacking possible, JS-readable cookies).
  Low      - hardening and information leaks (nosniff, Referrer-Policy,
             X-Powered-By, server version, cookie Secure/SameSite).
  Info     - worth knowing, not a vulnerability (SSH open, skipped checks).
"""

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}

# Points removed from a perfect score of 100 for each finding.
WEIGHTS = {"Critical": 40, "High": 20, "Medium": 8, "Low": 3, "Info": 0}

# OWASP Top 10 (2021) categories used by the checks.
A01 = "A01:2021 Broken Access Control"
A02 = "A02:2021 Cryptographic Failures"
A03 = "A03:2021 Injection"
A05 = "A05:2021 Security Misconfiguration"


def finding(check, title, severity, owasp, detail, fix):
    if severity not in SEVERITY_ORDER:
        raise ValueError(f"Unknown severity: {severity}")
    return {"check": check, "title": title, "severity": severity,
            "owasp": owasp, "detail": detail, "fix": fix}


def sort_findings(findings):
    """Worst first; ties keep the order the checks produced them in."""
    return sorted(findings, key=lambda f: SEVERITY_ORDER[f["severity"]])


def grade_for(score):
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def summarize(findings):
    counts = {sev: 0 for sev in SEVERITY_ORDER}
    for f in findings:
        counts[f["severity"]] += 1
    score = max(0, 100 - sum(WEIGHTS[f["severity"]] for f in findings))
    return {"counts": counts, "score": score, "grade": grade_for(score)}
