"""All settings come from environment variables so nothing secret lives in git.

Values are read when needed (not cached at import) so tests can change them.
"""
import os

from dotenv import load_dotenv

load_dotenv()  # reads backend/.env if it exists; real env vars win

# SAFETY: only these hosts can ever be scanned. Add your own with
#   ALLOWED_HOSTS=my-app.vercel.app,api.my-app.com
DEFAULT_ALLOWED_HOSTS = {"localhost", "127.0.0.1", "testphp.vulnweb.com"}


def allowed_hosts():
    extra = {h.strip().lower() for h in os.getenv("ALLOWED_HOSTS", "").split(",") if h.strip()}
    return DEFAULT_ALLOWED_HOSTS | extra


def is_allowed(host):
    return bool(host) and host.lower() in allowed_hosts()


def db_path():
    return os.getenv("VULNSCAN_DB", "scans.db")


def frontend_origins():
    return [o.strip() for o in os.getenv("FRONTEND_ORIGINS", "http://localhost:5173").split(",") if o.strip()]


REQUEST_TIMEOUT = 10  # seconds, for every outbound HTTP request
