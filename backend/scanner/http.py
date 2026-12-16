"""HTTP helper that respects the allowlist even across redirects.

`requests` follows redirects by default. Without this helper, scanning an
allowed host that answers `302 Location: https://someone-else.com` would make
VulnScan send traffic to a site that is NOT on the allowlist.
"""
import ipaddress
import socket
from urllib.parse import urljoin, urlparse

import requests

from config import REQUEST_TIMEOUT, is_allowed

USER_AGENT = "VulnScan/1.0 (+authorised testing only)"
MAX_REDIRECTS = 5


class RedirectBlocked(Exception):
    pass


def safe_get(url, **kwargs):
    headers = {"User-Agent": USER_AGENT, **kwargs.pop("headers", {})}
    for _ in range(MAX_REDIRECTS + 1):
        r = requests.get(url, headers=headers, timeout=REQUEST_TIMEOUT,
                         allow_redirects=False, **kwargs)
        if not r.is_redirect:
            return r
        nxt = urljoin(url, r.headers["Location"])
        if not is_allowed(urlparse(nxt).hostname):
            raise RedirectBlocked(f"Redirect to '{urlparse(nxt).hostname}' blocked: host not in allowlist")
        url = nxt
    raise RedirectBlocked(f"More than {MAX_REDIRECTS} redirects")


def is_local_host(host):
    """True for localhost / 127.x / ::1 - used to soften findings that only matter on the internet."""
    try:
        return ipaddress.ip_address(socket.gethostbyname(host)).is_loopback
    except (OSError, ValueError):
        return False


def set_cookie_headers(response):
    """All Set-Cookie headers (requests merges them, urllib3 keeps them separate)."""
    try:
        return response.raw.headers.getlist("Set-Cookie")
    except AttributeError:
        value = response.headers.get("Set-Cookie")
        return [value] if value else []
