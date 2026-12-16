"""Shared fixtures. No test touches the network: every HTTP/socket call is faked."""
from types import SimpleNamespace

import pytest
from requests.structures import CaseInsensitiveDict


def fake_response(url="https://app.test/", headers=None, text="", status=200):
    """Looks enough like requests.Response for our scanner code."""
    return SimpleNamespace(url=url, headers=CaseInsensitiveDict(headers or {}), text=text,
                           status_code=status, raw=None, is_redirect=300 <= status < 400)


@pytest.fixture(autouse=True)
def clean_env(monkeypatch, tmp_path):
    monkeypatch.setenv("VULNSCAN_DB", str(tmp_path / "test.db"))
    monkeypatch.setenv("VULNSCAN_USER", "tester")
    monkeypatch.setenv("VULNSCAN_PASSWORD", "s3cret-pass")
    monkeypatch.setenv("JWT_SECRET", "test-secret-that-is-long-enough-for-hs256")
    monkeypatch.setenv("ALLOWED_HOSTS", "app.test")
