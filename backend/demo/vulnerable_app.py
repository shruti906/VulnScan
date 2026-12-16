"""A deliberately vulnerable local app so you can test VulnScan without the internet.

    python demo/vulnerable_app.py            # vulnerable, http://127.0.0.1:5001
    python demo/vulnerable_app.py --fixed    # same app with every issue fixed

Then scan  http://127.0.0.1:5001/products?id=1&q=shoes  in VulnScan.
It only listens on 127.0.0.1, so nobody else on your network can reach it.
DO NOT deploy this file anywhere.
"""
import argparse
import html
import sqlite3
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.executescript("""
CREATE TABLE products(id INTEGER, name TEXT);
INSERT INTO products VALUES (1, 'Running shoes'), (2, 'Water bottle');
""")

FIXED = False


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass  # keep the console quiet

    def version_string(self):
        return "demo" if FIXED else super().version_string()  # fixed mode hides the version

    def do_GET(self):
        url = urlparse(self.path)
        params = {k: v[0] for k, v in parse_qs(url.query).items()}
        product_id, q = params.get("id", "1"), params.get("q", "")

        try:
            if FIXED:
                rows = DB.execute("SELECT name FROM products WHERE id = ?", (product_id,)).fetchall()
            else:
                # VULNERABLE: user input glued straight into SQL.
                rows = DB.execute(f"SELECT name FROM products WHERE id = '{product_id}'").fetchall()
            products = ", ".join(r[0] for r in rows) or "none"
        except sqlite3.Error as e:
            # VULNERABLE (when not fixed): raw DB error shown to the user.
            products = "error" if FIXED else f"sqlite3.OperationalError: {e}"

        shown_q = html.escape(q) if FIXED else q  # VULNERABLE: reflected without escaping
        body = f"<h1>Shop</h1><p>Products: {products}</p><p>You searched for: {shown_q}</p>".encode()

        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        if FIXED:
            self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Set-Cookie", "session_id=demo123; HttpOnly; Secure; SameSite=Strict; Path=/")
        else:
            self.send_header("X-Powered-By", "PHP/5.6.40")
            self.send_header("Set-Cookie", "session_id=demo123; Path=/")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--fixed", action="store_true")
    ap.add_argument("--port", type=int, default=5001)
    args = ap.parse_args()
    FIXED = args.fixed
    print(f"Demo app ({'FIXED' if FIXED else 'VULNERABLE'}) on http://127.0.0.1:{args.port}/products?id=1&q=shoes")
    HTTPServer(("127.0.0.1", args.port), Handler).serve_forever()
