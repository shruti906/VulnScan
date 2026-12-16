"""HTTPS, certificate validity / expiry and negotiated TLS version.

Uses only Python's ssl module: one TLS handshake, no HTTP request.
"""
import socket
import ssl
import time
from urllib.parse import urlparse

from config import REQUEST_TIMEOUT
from .findings import A02, finding
from .http import is_local_host

RENEW_WARNING_DAYS = 30  # Let's Encrypt renews at 30 days left, so less than that means renewal is failing


def check_tls(url):
    p = urlparse(url)
    host = p.hostname

    if p.scheme != "https":
        if is_local_host(host):
            return [finding("tls", "Local dev server uses HTTP", "Info", A02,
                            "Fine on your own laptop. Make sure the deployed version is HTTPS-only.",
                            "Nothing to do locally; enforce HTTPS + HSTS in production.")]
        return [finding("tls", "Site is not using HTTPS", "High", A02,
                        "Passwords, cookies and tokens travel in clear text and can be read or changed on the network.",
                        "Serve the site over HTTPS and redirect all HTTP traffic to it.")]

    port = p.port or 443
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=REQUEST_TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert, version = tls.getpeercert(), tls.version()
    except ssl.SSLCertVerificationError as e:
        return [finding("tls", "Certificate is not trusted", "High", A02,
                        f"Browsers will show a warning and users learn to click through it. Reason: {e.verify_message}",
                        "Install a certificate from a trusted CA for this exact hostname (e.g. Let's Encrypt).")]
    except ssl.SSLError as e:
        return [finding("tls", "TLS handshake failed", "High", A02,
                        f"A modern client could not negotiate TLS: {e.reason or e}",
                        "Enable TLS 1.2 and 1.3 with modern cipher suites.")]

    findings = []
    days_left = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) / 86400)
    if days_left < 0:
        findings.append(finding("tls", "Certificate has expired", "High", A02,
                                f"Expired {-days_left} days ago; every visitor sees a security error.",
                                "Renew the certificate and automate renewal."))
    elif days_left < RENEW_WARNING_DAYS:
        findings.append(finding("tls", f"Certificate expires in {days_left} days", "Medium", A02,
                                "Auto-renewal normally happens at 30 days left, so it may be broken.",
                                "Check your renewal job (certbot / hosting provider) and renew now."))

    if version in ("SSLv3", "TLSv1", "TLSv1.1"):
        findings.append(finding("tls", f"Outdated protocol negotiated: {version}", "High", A02,
                                "The best protocol the server offers is deprecated (RFC 8996) and has known attacks.",
                                "Allow only TLS 1.2 and TLS 1.3."))
    else:
        findings.append(finding("tls", f"HTTPS OK ({version}, cert valid {days_left} more days)", "Info", A02,
                                "Certificate is trusted and the protocol is modern.", "Nothing to do."))
    return findings
