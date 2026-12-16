"""SQLite storage for scan reports. One short-lived connection per call = thread safe."""
import json
import sqlite3
import time
from contextlib import closing

from config import db_path

SCHEMA = """CREATE TABLE IF NOT EXISTS scans(
    id INTEGER PRIMARY KEY,
    owner TEXT NOT NULL,
    url TEXT NOT NULL,
    ts REAL NOT NULL,
    score INTEGER NOT NULL,
    grade TEXT NOT NULL,
    findings TEXT NOT NULL
)"""


def _conn():
    return sqlite3.connect(db_path())


def init_db():
    with closing(_conn()) as c, c:
        c.execute(SCHEMA)


def save_scan(owner, url, summary, findings):
    """Returns (scan_id, timestamp)."""
    ts = time.time()
    with closing(_conn()) as c, c:
        cur = c.execute(
            "INSERT INTO scans(owner, url, ts, score, grade, findings) VALUES(?,?,?,?,?,?)",
            (owner, url, ts, summary["score"], summary["grade"], json.dumps(findings)))
        return cur.lastrowid, ts


def list_scans(owner, limit=20):
    with closing(_conn()) as c:
        rows = c.execute("SELECT id, url, ts, score, grade, findings FROM scans WHERE owner=? "
                         "ORDER BY id DESC LIMIT ?", (owner, limit)).fetchall()
    return [{"id": r[0], "url": r[1], "ts": r[2], "score": r[3], "grade": r[4],
             "count": len(json.loads(r[5]))} for r in rows]


def get_scan(owner, scan_id):
    with closing(_conn()) as c:
        r = c.execute("SELECT id, url, ts, findings FROM scans WHERE id=? AND owner=?",
                      (scan_id, owner)).fetchone()
    if not r:
        return None
    return {"id": r[0], "url": r[1], "ts": r[2], "findings": json.loads(r[3])}
