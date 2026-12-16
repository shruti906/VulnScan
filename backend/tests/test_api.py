import time

import jwt
import pytest
from fastapi.testclient import TestClient

import auth
import main
from scanner.findings import finding


@pytest.fixture
def client(monkeypatch):
    auth._failed.clear()
    # Replace real checks with fast fake ones so the API test needs no network.
    monkeypatch.setattr(main, "CHECKS", [
        lambda url: [finding("headers", "No Content-Security-Policy", "Medium", "A05", "", "")],
        lambda url: [finding("ports", "Port 6379 open", "Critical", "A05", "", "")],
    ])
    with TestClient(main.app) as c:
        yield c


def login(client, user="tester", pw="s3cret-pass"):
    return client.post("/auth/login", json={"username": user, "password": pw})


@pytest.fixture
def token(client):
    return {"Authorization": f"Bearer {login(client).json()['access_token']}"}


def test_health(client):
    assert client.get("/health").json() == {"status": "ok"}


def test_login_ok_returns_valid_jwt(client):
    r = login(client)
    assert r.status_code == 200
    payload = jwt.decode(r.json()["access_token"], "test-secret-that-is-long-enough-for-hs256", algorithms=["HS256"])
    assert payload["sub"] == "tester"


def test_login_wrong_password(client):
    assert login(client, pw="nope").status_code == 401


def test_login_rate_limited_after_5_failures(client):
    for _ in range(5):
        login(client, pw="nope")
    assert login(client).status_code == 429


def test_scan_requires_token(client):
    assert client.post("/scan", json={"url": "http://localhost:5000"}).status_code == 401


def test_expired_token_rejected(client):
    old = jwt.encode({"sub": "tester", "exp": int(time.time()) - 10},
                     "test-secret-that-is-long-enough-for-hs256", algorithm="HS256")
    r = client.get("/scans", headers={"Authorization": f"Bearer {old}"})
    assert r.status_code == 401 and "expired" in r.json()["detail"]


def test_forged_token_rejected(client):
    forged = jwt.encode({"sub": "tester"}, "wrong-secret-wrong-secret-wrong-secret", algorithm="HS256")
    assert client.get("/scans", headers={"Authorization": f"Bearer {forged}"}).status_code == 401


def test_host_not_in_allowlist_is_refused(client, token):
    r = client.post("/scan", json={"url": "https://google.com"}, headers=token)
    assert r.status_code == 403 and "allowlist" in r.json()["detail"]


@pytest.mark.parametrize("bad", ["ftp://localhost/", "localhost:5000", "javascript:alert(1)"])
def test_bad_scheme_refused(client, token, bad):
    assert client.post("/scan", json={"url": bad}, headers=token).status_code == 400


def test_scan_sorts_saves_and_reports(client, token):
    r = client.post("/scan", json={"url": "https://app.test/"}, headers=token)
    assert r.status_code == 200
    body = r.json()
    assert [f["severity"] for f in body["findings"]] == ["Critical", "Medium"]
    assert body["summary"]["score"] == 52 and body["summary"]["grade"] == "D"

    history = client.get("/scans", headers=token).json()
    assert history[0]["id"] == body["id"] and history[0]["grade"] == "D"

    full = client.get(f"/scans/{body['id']}", headers=token).json()
    assert full["findings"] == body["findings"]


def test_crashing_check_becomes_info_finding(client, token, monkeypatch):
    def boom(url):
        raise ConnectionError("target down")
    monkeypatch.setattr(main, "CHECKS", [boom])
    body = client.post("/scan", json={"url": "https://app.test/"}, headers=token).json()
    assert body["findings"][0]["severity"] == "Info" and "target down" in body["findings"][0]["detail"]


def test_unknown_report_404(client, token):
    assert client.get("/scans/9999", headers=token).status_code == 404
