"""Tests for v0.5: streaming answers, interruption, neural-voice helpers."""

import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from jarvis.assistant import match_intent, respond
from jarvis.brain import Brain
from jarvis.ears import is_stop_phrase
from jarvis.voice import Voice, split_sentences


class StreamingOllama(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.send_response(200)
        self.end_headers()
        for piece in ["Good evening", ", sir. ", "**Nothing** weird ", "today. Your network ", "looks clean"]:
            self.wfile.write((json.dumps({"message": {"content": piece}, "done": False}) + "\n").encode())
        self.wfile.write((json.dumps({"message": {"content": "."}, "done": True}) + "\n").encode())


class StreamTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), StreamingOllama)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_sentences_arrive_one_by_one(self):
        sentences = []
        brain = Brain(url=self.url)
        reply = brain.ask_stream("anything weird?", None, sentences.append)
        self.assertEqual(sentences, ["Good evening, sir.", "Nothing weird today.", "Your network looks clean."])
        self.assertEqual(reply, "Good evening, sir. Nothing weird today. Your network looks clean.")
        self.assertEqual(len(brain.history), 2)


class InterruptTests(unittest.TestCase):

    def test_stop_intent_only_for_short_commands(self):
        self.assertEqual(match_intent("stop"), "stop")
        self.assertEqual(match_intent("jarvis stop"), "stop")
        self.assertEqual(match_intent("ok enough"), "stop")
        self.assertNotEqual(match_intent("how do I stop a port scan on my network"), "stop")
        self.assertEqual(respond("stop", None).action, "stop")

    def test_stop_phrase_while_speaking(self):
        self.assertTrue(is_stop_phrase("stop"))
        self.assertTrue(is_stop_phrase("jarvis stop"))
        self.assertFalse(is_stop_phrase("stop the service and check the logs"))
        self.assertFalse(is_stop_phrase("the attacker could not stop"))

    def test_voice_stop_clears_queue(self):
        v = Voice(prefer_piper=False)
        v.ready.wait(5)
        v.say("One. Two. Three. Four.")
        v.stop()
        v.wait()
        self.assertEqual(v._queue.unfinished_tasks, 0)

    def test_split_sentences(self):
        self.assertEqual(split_sentences("Hello sir. All clear! Ready?"), ["Hello sir.", "All clear!", "Ready?"])


if __name__ == "__main__":
    unittest.main()
