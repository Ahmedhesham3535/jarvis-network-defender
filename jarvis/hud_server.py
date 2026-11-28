"""The HUD's private web server.

The new interface is a web page, so it needs a tiny web server inside Jarvis. A web server
on a security tool is an attack surface, so it is locked down:

  1. Bound to 127.0.0.1 only, on a random port: nothing on your Wi-Fi can even connect.
  2. Every API call must carry a random session token (created at startup, never stored).
     The token reaches the page in the URL *fragment* (#...), which browsers never send to
     servers or put in Referer headers.
  3. The token travels in a custom header (X-Jarvis-Token). Browsers won't let another
     website add custom headers to a cross-site request without a CORS "preflight", and this
     server never approves preflights - so a malicious web page you visit can't drive Jarvis.
  4. The Host header must be exactly 127.0.0.1:<port>. This blocks DNS-rebinding attacks
     (a hostile domain that suddenly resolves to 127.0.0.1).
  5. Only a fixed whitelist of UI files is served - no directory listing, no '..' paths.
  6. Strict Content-Security-Policy: the page can only load its own files, no inline scripts,
     no outside connections.
"""

import hmac
import json
import os
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

UI_FILES = {"/": ("index.html", "text/html; charset=utf-8"),
            "/index.html": ("index.html", "text/html; charset=utf-8"),
            "/hud.css": ("hud.css", "text/css; charset=utf-8"),
            "/hud.js": ("hud.js", "application/javascript; charset=utf-8")}
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
       "connect-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
MAX_BODY = 4096


class HudServer:
    def __init__(self, core, ui_dir: str, port: int = 0):
        self.core = core
        self.ui_dir = ui_dir
        self.token = secrets.token_urlsafe(32)
        self.last_seen = 0.0                  # last time the page polled (window still open?)
        handler = self._make_handler()
        self.httpd = ThreadingHTTPServer(("127.0.0.1", port), handler)
        self.httpd.daemon_threads = True
        self.port = self.httpd.server_address[1]

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/#{self.token}"

    def start(self):
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()

    def _make_handler(server_self):
        class Handler(BaseHTTPRequestHandler):
            server_version = "Jarvis"
            sys_version = ""

            def log_message(self, *args):      # no console spam
                pass

            # -------------------------------------------------------- helpers
            def _headers(self, status, ctype, length):
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(length))
                self.send_header("Content-Security-Policy", CSP)
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("Cache-Control", "no-store")
                self.end_headers()

            def _json(self, status, data):
                body = json.dumps(data, default=str).encode()
                self._headers(status, "application/json", len(body))
                self.wfile.write(body)

            def _host_ok(self):
                return self.headers.get("Host") == f"127.0.0.1:{server_self.port}"

            def _token_ok(self):
                sent = self.headers.get("X-Jarvis-Token", "")
                return hmac.compare_digest(sent.encode(), server_self.token.encode())

            # -------------------------------------------------------- GET
            def do_GET(self):
                if not self._host_ok():
                    return self._json(403, {"error": "bad host"})
                url = urlparse(self.path)
                if url.path in UI_FILES:
                    name, ctype = UI_FILES[url.path]
                    try:
                        with open(os.path.join(server_self.ui_dir, name), "rb") as f:
                            body = f.read()
                    except OSError:
                        return self._json(404, {"error": "missing"})
                    self._headers(200, ctype, len(body))
                    return self.wfile.write(body)
                if url.path == "/api/poll":
                    if not self._token_ok():
                        return self._json(401, {"error": "token"})
                    server_self.last_seen = time.time()
                    try:
                        since = int(parse_qs(url.query).get("since", ["0"])[0])
                    except ValueError:
                        since = 0
                    core = server_self.core
                    return self._json(200, {"state": core.snapshot(), "events": core.events_since(since)})
                return self._json(404, {"error": "not found"})

            # -------------------------------------------------------- POST
            def do_POST(self):
                if not self._host_ok():
                    return self._json(403, {"error": "bad host"})
                if not self._token_ok():
                    return self._json(401, {"error": "token"})
                if urlparse(self.path).path != "/api/action":
                    return self._json(404, {"error": "not found"})
                if not (self.headers.get("Content-Type") or "").startswith("application/json"):
                    return self._json(415, {"error": "json only"})
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    length = 0
                if length <= 0 or length > MAX_BODY:
                    return self._json(413, {"error": "size"})
                try:
                    data = json.loads(self.rfile.read(length))
                    name, args = str(data["action"]), data.get("args") or {}
                    if not isinstance(args, dict):
                        raise ValueError
                except (ValueError, KeyError, TypeError):
                    return self._json(400, {"error": "bad request"})
                try:
                    return self._json(200, server_self.core.action(name, args))
                except Exception as exc:          # report, never crash the server
                    return self._json(500, {"error": str(exc)[:200]})

            def do_OPTIONS(self):                # never approve CORS preflights
                self._json(403, {"error": "no cross-origin access"})

        return Handler
