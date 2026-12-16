"""Common risky TCP ports.

A plain TCP connect() to each port: if the handshake completes, something is
listening. No banners are grabbed and nothing is sent, so it is safe.
"""
import socket
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse

from .findings import A05, finding
from .http import is_local_host

# port -> (service, severity when internet-facing, why it matters)
PORTS = {
    21: ("FTP", "High", "Sends usernames and passwords in clear text."),
    22: ("SSH", "Info", "Normal for servers. Keep it key-only and patched."),
    23: ("Telnet", "High", "Unencrypted remote shell - credentials can be sniffed."),
    25: ("SMTP", "Info", "Mail server. Make sure it is not an open relay."),
    3306: ("MySQL", "High", "A database should never be reachable from the internet; it invites brute force."),
    3389: ("RDP", "High", "Top ransomware entry point (brute force, BlueKeep-style bugs)."),
    5432: ("PostgreSQL", "High", "A database should never be reachable from the internet; it invites brute force."),
    6379: ("Redis", "Critical", "No password by default. Anyone can read/write all data and often get code execution via CONFIG SET."),
    9200: ("Elasticsearch", "Critical", "Older versions have no auth; entire indexes get dumped or wiped."),
    27017: ("MongoDB", "Critical", "Default installs had no auth; exposed instances are mass-ransomed by bots."),
}
CONNECT_TIMEOUT = 1.0


def _probe(host, port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(CONNECT_TIMEOUT)
        return s.connect_ex((host, port)) == 0


def check_ports(url):
    host = urlparse(url).hostname
    local = is_local_host(host)
    with ThreadPoolExecutor(max_workers=len(PORTS)) as ex:
        results = dict(zip(PORTS, ex.map(lambda p: _probe(host, p), PORTS)))

    findings = []
    for port, is_open in results.items():
        if not is_open:
            continue
        service, severity, why = PORTS[port]
        if local:
            # My rule: on loopback nobody else can reach it, so it is only a reminder.
            findings.append(finding("ports", f"Port {port} open locally ({service})", "Info", A05,
                                    f"Only reachable from this machine. {why}",
                                    f"Make sure {service} is NOT exposed when you deploy (bind to 127.0.0.1 / private network)."))
        else:
            findings.append(finding("ports", f"Port {port} open to the internet ({service})", severity, A05, why,
                                    "Close it or allow only trusted IPs with a firewall / security group."
                                    if severity != "Info" else "Confirm it is needed and hardened."))
    return findings
