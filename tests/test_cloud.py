"""Tests for the optional Claude cloud brain, using a fake Anthropic server (no real key, no internet)."""

import json
import os
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

from jarvis import brain as brain_mod
from jarvis.brain import Brain, BrainError

FAKE_KEY = "sk-ant-test-not-a-real-key"
SEEN = {}


def sse(event: dict) -> bytes:
    return f"event: {event['type']}\ndata: {json.dumps(event)}\n\n".encode()


class FakeAnthropic(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _auth_ok(self):
        SEEN["key"] = self.headers.get("x-api-key")
        SEEN["version"] = self.headers.get("anthropic-version")
        if SEEN["key"] != FAKE_KEY:
            self.send_response(401)
            self.end_headers()
            self.wfile.write(json.dumps({"type": "error", "error": {"type": "authentication_error",
                                                                   "message": "invalid x-api-key"}}).encode())
            return False
        return True

    def do_GET(self):                       # /v1/models/<id>
        if not self._auth_ok():
            return
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps({"id": self.path.rsplit("/", 1)[-1], "type": "model"}).encode())

    def do_POST(self):                      # /v1/messages
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        SEEN["body"] = body
        if not self._auth_ok():
            return
        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.end_headers()
        self.wfile.write(sse({"type": "message_start", "message": {}}))
        self.wfile.write(sse({"type": "content_block_start", "index": 0, "content_block": {"type": "thinking"}}))
        self.wfile.write(sse({"type": "content_block_delta", "index": 0,
                              "delta": {"type": "thinking_delta", "thinking": "private reasoning."}}))
        for text in ["Good evening", ", sir. A port scan ", "probes many ports. ", "It maps T1046."]:
            self.wfile.write(sse({"type": "content_block_delta", "index": 1,
                                  "delta": {"type": "text_delta", "text": text}}))
        self.wfile.write(sse({"type": "message_stop"}))


class CloudBrainTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), FakeAnthropic)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.api = f"http://127.0.0.1:{cls.server.server_address[1]}/v1"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        SEEN.clear()
        self.patches = [mock.patch.object(brain_mod, "ANTHROPIC_API", self.api),
                        mock.patch.object(brain_mod, "api_key", lambda: os.environ.get("TEST_KEY"))]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()

    def test_streams_sentences_and_skips_thinking(self):
        with mock.patch.dict(os.environ, {"TEST_KEY": FAKE_KEY}):
            sentences = []
            b = Brain(model="claude-haiku-5-5")
            reply = b.ask_stream("what is a port scan", None, sentences.append)
        self.assertEqual(sentences, ["Good evening, sir.", "A port scan probes many ports.", "It maps T1046."])
        self.assertNotIn("private reasoning", reply)
        self.assertEqual(SEEN["key"], FAKE_KEY)
        self.assertEqual(SEEN["body"]["model"], "claude-haiku-5-5")
        self.assertIn("JARVIS", SEEN["body"]["system"])
        self.assertEqual(SEEN["body"]["output_config"], {"effort": "low"})
        self.assertEqual(SEEN["body"]["messages"][-1], {"role": "user", "content": "what is a port scan"})
        self.assertEqual(len(b.history), 2)

    def test_status_ready_with_key(self):
        with mock.patch.dict(os.environ, {"TEST_KEY": FAKE_KEY}):
            st = Brain(model="claude-sonnet-5-5").status()
        self.assertTrue(st["ready"])
        self.assertTrue(st["cloud"])

    def test_no_key(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("TEST_KEY", None)
            st = Brain(model="claude-haiku-5-5").status()
        self.assertFalse(st["ready"])
        self.assertIn("ANTHROPIC_API_KEY", st["message"])

    def test_bad_key_error_never_contains_key(self):
        secret = "sk-ant-WRONG-secret-value"
        with mock.patch.dict(os.environ, {"TEST_KEY": secret}):
            with self.assertRaises(BrainError) as ctx:
                Brain(model="claude-haiku-5-5").ask("hi", None)
        self.assertIn("401", str(ctx.exception))
        self.assertNotIn(secret, str(ctx.exception))

    def test_local_models_never_use_cloud(self):
        self.assertFalse(brain_mod.is_cloud("qwen3.5:9b"))
        with self.assertRaises(BrainError):
            Brain(model="qwen3.5:9b", url="http://api.anthropic.com")   # Ollama URL must stay local


if __name__ == "__main__":
    unittest.main()
