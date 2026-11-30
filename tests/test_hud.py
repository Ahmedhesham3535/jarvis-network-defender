"""Security and behaviour tests for the HUD server and JarvisCore."""

import http.client
import json
import os
import tempfile
import unittest

from jarvis.core import JarvisCore
from jarvis.hud_server import HudServer

UI_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "ui")


class FakeCore:
    def __init__(self):
        self.actions = []

    def snapshot(self):
        return {"ok": True}

    def events_since(self, seq):
        return [{"seq": seq + 1, "type": "log", "text": "hi"}]

    def action(self, name, args):
        self.actions.append((name, args))
        return {"ok": True}


class HudServerTests(unittest.TestCase):

    def setUp(self):
        self.core = FakeCore()
        self.server = HudServer(self.core, UI_DIR)
        self.server.start()
        self.host = f"127.0.0.1:{self.server.port}"

    def tearDown(self):
        self.server.stop()

    def request(self, method, path, headers=None, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.server.port, timeout=5)
        hdrs = {"Host": self.host}
        hdrs.update(headers or {})
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp, data

    def auth(self, extra=None):
        h = {"X-Jarvis-Token": self.server.token}
        h.update(extra or {})
        return h

    def test_listens_on_localhost_only(self):
        self.assertEqual(self.server.httpd.server_address[0], "127.0.0.1")

    def test_ui_served_with_security_headers(self):
        resp, body = self.request("GET", "/")
        self.assertEqual(resp.status, 200)
        self.assertIn(b"hud.js", body)
        csp = resp.getheader("Content-Security-Policy")
        self.assertIn("default-src 'none'", csp)
        self.assertIn("script-src 'self'", csp)
        self.assertEqual(resp.getheader("X-Content-Type-Options"), "nosniff")

    def test_api_needs_token(self):
        resp, _ = self.request("GET", "/api/poll?since=0")
        self.assertEqual(resp.status, 401)
        resp, _ = self.request("GET", "/api/poll?since=0", {"X-Jarvis-Token": "wrong"})
        self.assertEqual(resp.status, 401)
        resp, body = self.request("GET", "/api/poll?since=0", self.auth())
        self.assertEqual(resp.status, 200)
        self.assertEqual(json.loads(body)["state"], {"ok": True})

    def test_dns_rebinding_blocked(self):
        resp, _ = self.request("GET", "/", {"Host": "evil.example.com"})
        self.assertEqual(resp.status, 403)
        resp, _ = self.request("GET", "/api/poll", self.auth({"Host": f"localhost:{self.server.port}"}))
        self.assertEqual(resp.status, 403)

    def test_no_path_traversal_or_other_files(self):
        for path in ("/../app.py", "/..%2Fapp.py", "/hud.py", "/ui/hud.js", "/output/alerts.jsonl"):
            resp, _ = self.request("GET", path)
            self.assertEqual(resp.status, 404, path)

    def test_cors_preflight_refused(self):
        resp, _ = self.request("OPTIONS", "/api/action", {"Origin": "https://evil.example.com",
                                                          "Access-Control-Request-Method": "POST"})
        self.assertEqual(resp.status, 403)
        self.assertIsNone(resp.getheader("Access-Control-Allow-Origin"))

    def test_action_requires_json_and_token(self):
        body = json.dumps({"action": "scan"})
        resp, _ = self.request("POST", "/api/action", {"Content-Type": "application/json"}, body)
        self.assertEqual(resp.status, 401)
        resp, _ = self.request("POST", "/api/action", self.auth({"Content-Type": "text/plain"}), body)
        self.assertEqual(resp.status, 415)
        resp, data = self.request("POST", "/api/action", self.auth({"Content-Type": "application/json"}), body)
        self.assertEqual(resp.status, 200)
        self.assertEqual(self.core.actions, [("scan", {})])

    def test_oversized_and_malformed_bodies(self):
        big = json.dumps({"action": "send", "args": {"text": "x" * 10000}})
        resp, _ = self.request("POST", "/api/action", self.auth({"Content-Type": "application/json"}), big)
        self.assertEqual(resp.status, 413)
        resp, _ = self.request("POST", "/api/action", self.auth({"Content-Type": "application/json"}), "{not json")
        self.assertEqual(resp.status, 400)

    def test_token_is_random_and_in_fragment(self):
        other = HudServer(self.core, UI_DIR)
        try:
            self.assertNotEqual(other.token, self.server.token)
            self.assertGreaterEqual(len(self.server.token), 40)
            self.assertIn("/#", self.server.url)       # fragment: never sent to a server
        finally:
            other.httpd.server_close()


class CoreTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.base = tempfile.mkdtemp()
        os.makedirs(os.path.join(cls.base, "captures"))
        open(os.path.join(cls.base, "captures", "real.pcap"), "wb").close()
        cls.core = JarvisCore(cls.base, user="Tester")

    def test_capture_path_only_inside_library(self):
        self.assertIsNotNone(self.core._capture_path("real.pcap"))
        for bad in ("../real.pcap", "..\\real.pcap", "/etc/passwd", "real.txt", "missing.pcap", ""):
            self.assertIsNone(self.core._capture_path(bad), bad)

    def test_snapshot_is_json_ready(self):
        snap = self.core.snapshot()
        json.dumps(snap)
        self.assertEqual([m["id"] for m in snap["mitre"]], ["T1046", "T1018", "T1110", "T1557.002", "T1200", "T1557.004"])
        self.assertEqual(snap["threat"]["level"], "green")
        self.assertEqual(snap["captures"][0]["name"], "real.pcap")

    def test_unknown_action_rejected(self):
        self.assertFalse(self.core.action("rm_rf", {})["ok"])

    def test_live_alert_raises_threat_and_mitre(self):
        core = JarvisCore(tempfile.mkdtemp(), user="Tester")
        core.voice.enabled = False
        core._live_alert({"alert_id": "1", "time": "2026-11-28T20:00:00+00:00", "rule": "Brute force",
                          "severity": "high", "mitre_technique": "T1110", "mitre_name": "Brute Force",
                          "src_ip": "192.168.1.66", "dest_ip": "192.168.1.2", "description": "d",
                          "recommendation": "r", "source_file": "live"})
        snap = core.snapshot()
        self.assertEqual(snap["threat"]["level"], "red")
        self.assertEqual({m["id"]: m["count"] for m in snap["mitre"]}["T1110"], 1)
        self.assertNotIn("_ts", snap["alerts"][0])
        attacker = [d for d in snap["network"]["devices"] if d["ip"] == "192.168.1.66"]
        self.assertEqual(attacker[0]["threat"], "attacker")
        self.assertTrue(any(e["type"] == "alert" for e in core.events_since(0)))


if __name__ == "__main__":
    unittest.main()
