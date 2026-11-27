"""Tests for v0.4: voice-command helpers (no microphone needed)."""

import os
import tempfile
import time
import unittest
import zipfile

from jarvis.ears import extract_command, safe_extract
from jarvis.voice import Voice


class WakeWordTests(unittest.TestCase):

    def test_command_after_wake_word(self):
        self.assertEqual(extract_command("jarvis what websites did i visit"), (True, "what websites did i visit"))
        self.assertEqual(extract_command("hey jarvis brief me"), (True, "brief me"))
        self.assertEqual(extract_command("travis analyze"), (True, "analyze"))

    def test_wake_word_alone(self):
        self.assertEqual(extract_command("jarvis"), (True, ""))

    def test_no_wake_word(self):
        self.assertEqual(extract_command("nice weather today"), (False, ""))
        # mentioned late in a sentence = just talking about Jarvis, not to it
        self.assertEqual(extract_command("i was telling my friend about my project called jarvis"), (False, ""))


class ZipSafetyTests(unittest.TestCase):

    def test_normal_zip_extracts(self):
        with tempfile.TemporaryDirectory() as d:
            z = os.path.join(d, "ok.zip")
            with zipfile.ZipFile(z, "w") as zf:
                zf.writestr("model/conf.txt", "x")
            safe_extract(z, os.path.join(d, "out"))
            self.assertTrue(os.path.exists(os.path.join(d, "out", "model", "conf.txt")))

    def test_zip_slip_is_blocked(self):
        with tempfile.TemporaryDirectory() as d:
            z = os.path.join(d, "evil.zip")
            with zipfile.ZipFile(z, "w") as zf:
                zf.writestr("../../evil.bat", "bad")
            with self.assertRaises(ValueError):
                safe_extract(z, os.path.join(d, "out"))


class VoiceSpeakingTests(unittest.TestCase):

    def test_speaking_flag(self):
        v = Voice()               # no speech engine here -> silent, but the queue still works
        v.say("hello")
        self.assertTrue(v.speaking)
        v.wait()
        time.sleep(0.8)
        self.assertFalse(v.speaking)


if __name__ == "__main__":
    unittest.main()
