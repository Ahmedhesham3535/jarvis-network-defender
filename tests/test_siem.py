"""Tests for the Splunk HEC sender, against a fake HEC server on 127.0.0.1."""

import json
import os
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from jarvis import siem
from jarvis.siem import ConfigError, SplunkHEC, check_url

TOKEN = "11111111-2222-3333-4444-555555555555"


class FakeHEC:
    """Accepts events like Splunk's /services/collector/event, or fails on demand."""

    def __init__(self):
        self.events, self.auth = [], []
        self.mode = "ok"                      # ok | down503 | badtoken | badindex | redirect
        fake = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
                fake.auth.append(self.headers.get("Authorization"))
                if fake.mode == "redirect":
                    self.send_response(307)
                    self.send_header("Location", "http://127.0.0.1:9/steal")
                    self.end_headers()
                    return
                answers = {"down503": (503, {"text": "Server is busy", "code": 9}),
                           "badtoken": (403, {"text": "Invalid token", "code": 4}),
                           "badindex": (400, {"text": "Incorrect index", "code": 7})}
                status, reply = answers.get(fake.mode, (200, {"text": "Success", "code": 0}))
                if status == 200:
                    dec = json.JSONDecoder()
                    i = 0
                    while i < len(body):
                        obj, i = dec.raw_decode(body, i)
                        fake.events.append(obj)
                data = json.dumps(reply).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


ALERT = {"alert_id": "a1", "time": "2026-11-29T10:00:00+00:00", "rule": "Brute force", "severity": "high",
         "mitre_technique": "T1110", "src_ip": "192.168.1.66", "dest_ip": "192.168.1.2",
         "source_file": "live", "_ts": 123.0}


def wait_for(cond, timeout=8.0):
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.05)
    return False


class SiemTests(unittest.TestCase):

    def setUp(self):
        self.fake = FakeHEC()
        self.dir = tempfile.mkdtemp()
        self.logs = []
        self.old = (siem.BATCH_WAIT, siem.BACKOFF_MIN)
        siem.BATCH_WAIT, siem.BACKOFF_MIN = 0.2, 0.2

    def tearDown(self):
        siem.BATCH_WAIT, siem.BACKOFF_MIN = self.old
        self.fake.close()

    def make(self, **kw):
        s = SplunkHEC(self.dir, log=self.logs.append, token=TOKEN, url=self.fake.url, **kw)
        self.addCleanup(s.stop, 1.0)
        return s

    # ------------------------------------------------------------- delivery

    def test_alert_reaches_splunk_with_metadata(self):
        s = self.make()
        s.start()
        s.send_alert(ALERT, source="jarvis:guardian")
        self.assertTrue(wait_for(lambda: self.fake.events))
        ev = self.fake.events[0]
        self.assertEqual(ev["index"], "jarvis")
        self.assertEqual(ev["sourcetype"], "jarvis:alert")
        self.assertEqual(ev["source"], "jarvis:guardian")
        self.assertEqual(ev["event"]["src_ip"], "192.168.1.66")
        self.assertNotIn("_ts", ev["event"])                     # internal fields stay internal
        self.assertAlmostEqual(ev["time"], 1795946400.0, places=0)  # the alert's own time, not "now"
        self.assertEqual(self.fake.auth[0], "Splunk " + TOKEN)
        self.assertEqual(s.status()["state"], "connected")

    def test_many_alerts_are_batched(self):
        s = self.make()
        for i in range(120):
            s.send_alert(dict(ALERT, alert_id=str(i)), source="jarvis:guardian")
        s.start()
        self.assertTrue(wait_for(lambda: len(self.fake.events) == 120))
        self.assertLessEqual(len(self.fake.auth), 6)             # ~3 POSTs, not 120

    def test_heartbeat_sent_on_start(self):
        s = self.make(heartbeat=lambda: {"status": "alive", "guardian_running": True})
        s.start()
        self.assertTrue(wait_for(lambda: any(e["sourcetype"] == "jarvis:health" for e in self.fake.events)))

    # ------------------------------------------------------------- Splunk down

    def test_splunk_down_spools_then_replays(self):
        self.fake.mode = "down503"
        s = self.make()
        s.start()
        s.send_alert(ALERT, source="jarvis:guardian")
        self.assertTrue(wait_for(lambda: s.status()["spooled"] == 1))
        self.assertEqual(s.status()["state"], "offline")
        self.fake.mode = "ok"                                     # Splunk comes back
        self.assertTrue(wait_for(lambda: len(self.fake.events) == 1))
        self.assertTrue(wait_for(lambda: s.status()["spooled"] == 0))
        self.assertEqual(s.status()["state"], "connected")

    def test_unreachable_splunk_keeps_alert_on_disk(self):
        s = SplunkHEC(self.dir, token=TOKEN, url="http://127.0.0.1:9")   # nothing listens there
        s.start()
        s.send_alert(ALERT, source="jarvis:guardian")
        self.assertTrue(wait_for(lambda: s.status()["spooled"] == 1))
        s.stop(1.0)
        with open(s.spool_path) as f:
            self.assertEqual(json.loads(f.readline())["event"]["alert_id"], "a1")

    def test_normal_shutdown_says_goodbye(self):
        s = self.make()
        s.start()
        s.stop(1.0, goodbye={"version": "x"})
        last = [e for e in self.fake.events if e["sourcetype"] == "jarvis:health"][-1]
        self.assertEqual(last["event"]["status"], "stopping")

    def test_stop_saves_unsent_queue(self):
        s = self.make()                                            # never started
        s.send_alert(ALERT, source="jarvis:guardian")
        s.stop(0.1)
        self.assertEqual(s.status()["spooled"], 1)

    def test_damaged_spool_line_is_skipped(self):
        with open(os.path.join(self.dir, "siem_spool.jsonl"), "w") as f:
            f.write('{"broken\n' + json.dumps({"event": {"ok": 1}, "index": "jarvis"}) + "\n")
        s = self.make()
        s.start()
        s.send_alert(ALERT, source="jarvis:guardian")
        self.assertTrue(wait_for(lambda: len(self.fake.events) == 2))
        self.assertEqual(s.status()["dropped"], 1)

    # ------------------------------------------------------------- errors explained

    def test_bad_token_explained_without_leaking_it(self):
        self.fake.mode = "badtoken"
        s = self.make()
        s.start()
        s.send_alert(ALERT, source="jarvis:guardian")
        self.assertTrue(wait_for(lambda: s.status()["state"] == "error"))
        self.assertEqual(s.status()["detail"], "token rejected")
        everything = json.dumps(s.status()) + " ".join(self.logs)
        self.assertNotIn(TOKEN, everything)
        self.assertTrue(wait_for(lambda: s.status()["spooled"] == 1))   # kept for when it's fixed
        with open(s.spool_path) as f:
            self.assertNotIn(TOKEN, f.read())

    def test_missing_index_explained(self):
        self.fake.mode = "badindex"
        s = self.make()
        s.start()
        s.send_alert(ALERT, source="jarvis:guardian")
        self.assertTrue(wait_for(lambda: "index" in s.status()["detail"]))

    # ------------------------------------------------------------- token safety

    def test_redirect_is_not_followed(self):
        self.fake.mode = "redirect"
        s = self.make()
        s.start()
        s.send_alert(ALERT, source="jarvis:guardian")
        self.assertTrue(wait_for(lambda: s.status()["state"] in ("error", "offline")))
        self.assertIn("307", s.status()["detail"])
        self.assertEqual(self.fake.events, [])

    def test_no_token_means_off_and_silent(self):
        s = SplunkHEC(self.dir, token="", url=self.fake.url)
        s.start()
        s.send_alert(ALERT, source="jarvis:guardian")
        self.assertEqual(s.status()["state"], "off")
        time.sleep(0.4)
        self.assertEqual(self.fake.auth, [])
        self.assertEqual(s.status()["spooled"], 0)

    def test_token_added_after_start_is_found_by_test(self):
        s = SplunkHEC(self.dir, log=self.logs.append, url=self.fake.url)    # token read from env: none
        self.addCleanup(s.stop, 1.0)
        old = os.environ.pop(siem.TOKEN_NAME, None)
        try:
            s._token = ""
            s._configure()
            s.start()
            s.test()
            self.assertEqual(s.status()["state"], "off")
            self.assertTrue(any("Edit environment variables" in line for line in self.logs))
            os.environ[siem.TOKEN_NAME] = TOKEN                          # user adds it now
            s.test()
            self.assertTrue(wait_for(lambda: any(e["sourcetype"] == "jarvis:health" for e in self.fake.events)))
            self.assertEqual(s.status()["state"], "connected")
        finally:
            os.environ.pop(siem.TOKEN_NAME, None)
            if old is not None:
                os.environ[siem.TOKEN_NAME] = old

    def test_cleartext_to_another_machine_refused(self):
        with self.assertRaises(ConfigError):
            check_url("http://192.168.1.50:8088")
        s = SplunkHEC(self.dir, token=TOKEN, url="http://192.168.1.50:8088")
        self.assertEqual(s.status()["state"], "error")
        self.assertFalse(s.enabled)

    def test_tls_rules(self):
        self.assertIsNone(check_url("http://127.0.0.1:8088"))      # loopback http is allowed
        local = check_url("https://127.0.0.1:8088")
        self.assertFalse(local.check_hostname)                     # self-signed, never leaves the laptop
        remote = check_url("https://splunk.example.com:8088")
        self.assertTrue(remote.check_hostname)                     # another machine: full verification
        import ssl
        self.assertEqual(remote.verify_mode, ssl.CERT_REQUIRED)
        with self.assertRaises(ConfigError):
            check_url("ftp://127.0.0.1")

    def test_proxy_is_never_used(self):
        names = ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy", "NO_PROXY", "no_proxy")
        saved = {n: os.environ.get(n) for n in names}
        for n in names:
            os.environ.pop(n, None)
        os.environ["HTTPS_PROXY"] = os.environ["HTTP_PROXY"] = "http://127.0.0.1:9"
        try:
            s = self.make()
            s.start()
            s.send_alert(ALERT, source="jarvis:guardian")
            self.assertTrue(wait_for(lambda: self.fake.events))    # went direct, not via the "proxy"
        finally:
            for n, v in saved.items():
                if v is None:
                    os.environ.pop(n, None)
                else:
                    os.environ[n] = v


    # ------------------------------------------------------------- wired into Jarvis

    def test_live_guardian_alert_flows_to_splunk(self):
        from jarvis.core import JarvisCore
        core = JarvisCore(tempfile.mkdtemp(), user="Tester")
        core.voice.enabled = False
        core.siem = self.make(heartbeat=core._heartbeat)
        core.siem.start()
        core._live_alert(dict(ALERT, mitre_name="Brute Force", description="d", recommendation="r"))
        self.assertTrue(wait_for(lambda: any(e["sourcetype"] == "jarvis:alert" for e in self.fake.events)))
        alert = next(e for e in self.fake.events if e["sourcetype"] == "jarvis:alert")
        self.assertEqual(alert["source"], "jarvis:guardian")
        beat = next(e for e in self.fake.events if e["sourcetype"] == "jarvis:health")
        self.assertEqual(beat["event"]["status"], "alive")
        snap = core.snapshot()
        json.dumps(snap)
        self.assertEqual(snap["siem"]["state"], "connected")
        self.assertNotIn(TOKEN, json.dumps(snap))


if __name__ == "__main__":
    unittest.main()
