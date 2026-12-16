"""VulnScan API.

POST /auth/login   -> JWT
POST /scan         -> run all checks on an allow-listed URL (JWT required)
GET  /scans        -> your last 20 scans
GET  /scans/{id}   -> one full report (same shape as POST /scan, used for the JSON download)
"""
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from urllib.parse import urlparse

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

import auth
import db
from config import allowed_hosts, frontend_origins, is_allowed
from scanner.findings import finding, sort_findings, summarize
from scanner.headers import check_headers
from scanner.injection import check_injection
from scanner.ports import check_ports
from scanner.tls import check_tls

CHECKS = [check_headers, check_tls, check_ports, check_injection]


@asynccontextmanager
async def lifespan(_app):
    db.init_db()
    yield


app = FastAPI(title="VulnScan", version="1.0.0", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=frontend_origins(),
                   allow_methods=["GET", "POST"], allow_headers=["Authorization", "Content-Type"])


class LoginReq(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=128)


class ScanReq(BaseModel):
    url: str = Field(max_length=2048, examples=["http://localhost:5000"])


def build_report(scan_id, url, ts, findings):
    return {"id": scan_id, "url": url,
            "scanned_at": datetime.fromtimestamp(ts, timezone.utc).isoformat(),
            "summary": summarize(findings), "count": len(findings), "findings": findings}


def validate_target(url):
    p = urlparse(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise HTTPException(400, "URL must start with http:// or https:// and include a host.")
    if not is_allowed(p.hostname):
        raise HTTPException(403, f"'{p.hostname}' is not in the allowlist. Only scan apps you own "
                                 "(start the API with ALLOWED_HOSTS=your-app.com).")


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/auth/login")
def login(body: LoginReq, request: Request):
    ip = auth.rate_limit_login(request)
    if not auth.check_credentials(body.username, body.password):
        auth.record_failure(ip)
        raise HTTPException(401, "Wrong username or password")
    return {"access_token": auth.create_token(body.username), "token_type": "bearer",
            "expires_in": auth.TOKEN_TTL}


@app.get("/allowed-hosts")
def get_allowed_hosts(user: str = Depends(auth.current_user)):
    return sorted(allowed_hosts())


@app.post("/scan")
def scan(req: ScanReq, user: str = Depends(auth.current_user)):
    url = req.url.strip()
    validate_target(url)
    findings = []
    for check in CHECKS:
        try:
            findings += check(url)
        except Exception as e:  # one broken check must not kill the whole scan
            findings.append(finding(check.__name__.removeprefix("check_"), f"{check.__name__} could not finish",
                                    "Info", "-", f"{type(e).__name__}: {e}",
                                    "Check that the target is running and reachable."))
    findings = sort_findings(findings)
    scan_id, ts = db.save_scan(user, url, summarize(findings), findings)
    return build_report(scan_id, url, ts, findings)


@app.get("/scans")
def history(user: str = Depends(auth.current_user)):
    return db.list_scans(user)


@app.get("/scans/{scan_id}")
def report(scan_id: int, user: str = Depends(auth.current_user)):
    row = db.get_scan(user, scan_id)
    if not row:
        raise HTTPException(404, "Scan not found")
    return build_report(row["id"], row["url"], row["ts"], row["findings"])
