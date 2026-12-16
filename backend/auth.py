"""JWT login for the API.

Single admin account configured by env vars (this is a personal tool, not a
SaaS). Tokens are HS256 JWTs signed with JWT_SECRET and expire after 1 hour.
"""
import hmac
import os
import secrets
import time
from collections import defaultdict, deque

import jwt
from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

ALGORITHM = "HS256"
TOKEN_TTL = 3600  # seconds

# If JWT_SECRET is not set, use a random one: safe, but tokens die on restart.
_FALLBACK_SECRET = secrets.token_urlsafe(32)

# Brute-force protection: max 5 failed logins per IP per 5 minutes.
MAX_FAILS, WINDOW = 5, 300
_failed = defaultdict(deque)

bearer = HTTPBearer(auto_error=False)


def _secret():
    return os.getenv("JWT_SECRET") or _FALLBACK_SECRET


def check_credentials(username, password):
    expected_user = os.getenv("VULNSCAN_USER", "admin")
    expected_pass = os.getenv("VULNSCAN_PASSWORD", "changeme")
    # compare_digest takes the same time whether the first or last char is wrong (no timing leak).
    user_ok = hmac.compare_digest(username.encode(), expected_user.encode())
    pass_ok = hmac.compare_digest(password.encode(), expected_pass.encode())
    return user_ok and pass_ok


def rate_limit_login(request: Request):
    ip = request.client.host if request.client else "unknown"
    q = _failed[ip]
    while q and q[0] < time.time() - WINDOW:
        q.popleft()
    if len(q) >= MAX_FAILS:
        raise HTTPException(429, "Too many failed logins. Try again in a few minutes.")
    return ip


def record_failure(ip):
    _failed[ip].append(time.time())


def create_token(username):
    now = int(time.time())
    payload = {"sub": username, "iat": now, "exp": now + TOKEN_TTL}
    return jwt.encode(payload, _secret(), algorithm=ALGORITHM)


def current_user(creds: HTTPAuthorizationCredentials = Depends(bearer)):
    if creds is None:
        raise HTTPException(401, "Missing token", headers={"WWW-Authenticate": "Bearer"})
    try:
        # algorithms=[...] is pinned so a token signed with 'none' or another alg is rejected.
        payload = jwt.decode(creds.credentials, _secret(), algorithms=[ALGORITHM])
    except jwt.ExpiredSignatureError:
        raise HTTPException(401, "Token expired, log in again", headers={"WWW-Authenticate": "Bearer"})
    except jwt.InvalidTokenError:
        raise HTTPException(401, "Invalid token", headers={"WWW-Authenticate": "Bearer"})
    return payload["sub"]
