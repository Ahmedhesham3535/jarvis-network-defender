"""Tests for the brute force / password guessing rule (T1110)."""

import os
import tempfile
import unittest

from jarvis.alerts import build_alert
from jarvis.detections import BruteForceDetector, detect_brute_force, run_all_rules
from jarvis.guardian import LiveDetector
from jarvis.inventory import Inventory
from jarvis.models import PacketEvent

ATTACKER, VICTIM = "192.168.1.66", "192.168.1.2"


def syn(ts, port=22, src=ATTACKER, dst=VICTIM, sport=None):
    return PacketEvent(ts=ts, src=src, dst=dst, proto="TCP", sport=sport or 40000 + int(ts * 10) % 20000,
                       dport=port, flags="S")


def feed_all(events):
    det = BruteForceDetector()
    return [f for f in (det.feed(e) for e in events) if f]


class BruteForceTests(unittest.TestCase):

    def test_hydra_burst_is_brute_force(self):
        findings = feed_all([syn(1000 + i * 0.05) for i in range(30)])      # 30 attempts in 1.5 s
        self.assertEqual(findings[0]["severity"], "low")                     # 5th attempt: human level...
        self.assertEqual(findings[1]["severity"], "medium")                  # ...10th: tool speed, escalated
        self.assertTrue(findings[1]["escalated"])
        self.assertEqual(findings[1]["mitre_technique"], "T1110")
        self.assertEqual(len(findings), 2)                                   # no flood of repeats

    def test_full_speed_attack_reaches_high(self):
        findings = feed_all([syn(1000 + i * 0.02) for i in range(60)])
        self.assertEqual([f["severity"] for f in findings], ["low", "medium", "high"])

    def test_slow_human_guessing_is_caught(self):
        # 5 tries, one every 90 seconds: too slow for the 60 s window, caught by the 10-min window
        findings = feed_all([syn(1000 + i * 90, port=3389) for i in range(5)])
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual((f["severity"], f["rule"], f["mitre_technique"]), ("low", "Password guessing", "T1110.001"))
        self.assertEqual(f["service"], "RDP")

    def test_mistyped_password_is_fine(self):
        self.assertEqual(feed_all([syn(1000 + i * 20) for i in range(3)]), [])

    def test_very_slow_attempts_are_not_an_attack(self):
        # one try every 3 minutes never reaches 5 in 10 minutes
        self.assertEqual(feed_all([syn(1000 + i * 180) for i in range(20)]), [])

    def test_browsing_is_ignored(self):
        self.assertEqual(feed_all([syn(1000 + i * 0.01, port=443) for i in range(500)]), [])

    def test_smb_needs_more_evidence(self):
        self.assertEqual(feed_all([syn(1000 + i * 2, port=445) for i in range(12)]), [])   # normal Windows chatter
        findings = feed_all([syn(1000 + i * 0.1, port=445) for i in range(40)])
        self.assertEqual(findings[-1]["severity"], "medium")

    def test_cooldown_then_repeat(self):
        events = [syn(1000 + i * 0.5) for i in range(10)]                    # medium at 1000-1004.5
        events += [syn(1400 + i * 0.5) for i in range(10)]                   # same attack again 400 s later
        findings = feed_all(events)
        self.assertEqual([f["severity"] for f in findings], ["low", "medium", "medium"])

    def test_new_attack_after_long_quiet_is_judged_fresh(self):
        events = [syn(1000 + i * 0.1) for i in range(12)]              # medium...
        events += [syn(3000 + i * 60) for i in range(5)]               # ...30 min later a slow human guesser
        self.assertEqual([f["severity"] for f in feed_all(events)], ["low", "medium", "low"])

    def test_separate_targets_are_separate_attacks(self):
        events = [syn(1000 + i * 0.1, dst=f"192.168.1.{10 + i % 2}") for i in range(10)]
        self.assertEqual(len(feed_all(events)), 2)                           # 5 each -> two low alerts

    def test_alert_text(self):
        finding = feed_all([syn(1000 + i * 0.1, port=3389) for i in range(12)])[-1]
        alert = build_alert(finding, "live")
        self.assertIn("RDP", alert["description"])
        self.assertIn("4625", alert["recommendation"])
        self.assertIn("Logon Type 10", alert["recommendation"])
        self.assertEqual(alert["severity"], "medium")

    def test_capture_file_reports_worst_level_once(self):
        events = [syn(1000 + i * 0.02) for i in range(80)]
        findings = detect_brute_force(events)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "high")
        self.assertEqual(findings[0]["attempts_10min"], 80)
        rules = [f["rule"] for f in run_all_rules(events)]
        self.assertEqual(rules, ["Brute force"])                             # one port -> not a port scan


class GuardianBruteForceTests(unittest.TestCase):

    def test_live_detector_raises_brute_force(self):
        inv = Inventory(os.path.join(tempfile.mkdtemp(), "devices.json"))
        me = {"ip": VICTIM, "mac": "aa:aa:aa:aa:aa:02", "gateway": "192.168.1.1"}
        det = LiveDetector(inv, me)
        alerts = []
        for i in range(15):
            alerts += det.feed_event(syn(2000 + i * 0.1))
        rules = [(a["rule"], a["severity"]) for a in alerts]
        self.assertEqual(rules, [("Password guessing", "low"), ("Brute force", "medium")])
        self.assertEqual(alerts[-1]["detected_by"], "Jarvis Guardian")

    def test_port_scan_and_brute_force_together(self):
        inv = Inventory(os.path.join(tempfile.mkdtemp(), "devices.json"))
        det = LiveDetector(inv, {"ip": VICTIM, "gateway": "192.168.1.1"})
        alerts = []
        for port in range(1, 40):                                            # scan first...
            alerts += det.feed_event(syn(3000 + port * 0.01, port=port))
        for i in range(12):                                                  # ...then hammer SSH
            alerts += det.feed_event(syn(3010 + i * 0.1, port=22))
        rules = [a["rule"] for a in alerts]
        self.assertIn("Port scan", rules)
        self.assertIn("Brute force", rules)


if __name__ == "__main__":
    unittest.main()
