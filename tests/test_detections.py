"""Tests for the detection logic - no scapy and no capture files needed.

Run from the project folder:
    python -m unittest discover tests
"""

import json
import os
import tempfile
import unittest

from jarvis.alerts import build_alert, save_alerts
from jarvis.analyzer import analyze_capture, summarize
from jarvis.detections import detect_port_scans
from jarvis.models import PacketEvent

ATTACKER = "192.168.56.66"
TARGET = "192.168.56.20"
LAPTOP = "192.168.56.1"


def syn(ts, src, dst, dport):
    return PacketEvent(ts=ts, src=src, dst=dst, proto="TCP", sport=40000, dport=dport, flags="S", length=60)


def normal_browsing(start=0.0):
    """A client talking to a few web ports, plus the server's replies."""
    events = []
    for i, port in enumerate([443, 443, 80, 443]):
        t = start + i
        events.append(syn(t, LAPTOP, TARGET, port))
        events.append(PacketEvent(t + 0.01, TARGET, LAPTOP, "TCP", port, 50000 + i, "SA", 60))
        events.append(PacketEvent(t + 0.02, LAPTOP, TARGET, "TCP", 50000 + i, port, "PA", 500))
    return events


class PortScanTests(unittest.TestCase):

    def test_detects_fast_scan(self):
        events = [syn(i * 0.01, ATTACKER, TARGET, port) for i, port in enumerate(range(1, 201))]
        findings = detect_port_scans(events)
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f["src_ip"], ATTACKER)
        self.assertEqual(f["dest_ip"], TARGET)
        self.assertEqual(f["distinct_ports"], 200)
        self.assertEqual(f["mitre_technique"], "T1046")

    def test_normal_browsing_is_not_a_scan(self):
        self.assertEqual(detect_port_scans(normal_browsing()), [])

    def test_syn_ack_replies_are_ignored(self):
        # 50 SYN-ACKs from a server are replies, not connection attempts.
        events = [PacketEvent(i, TARGET, LAPTOP, "TCP", p, 50000, "SA", 60) for i, p in enumerate(range(1, 51))]
        self.assertEqual(detect_port_scans(events), [])

    def test_slow_scan_below_window_is_not_flagged(self):
        # 30 ports, but one every 10 seconds -> at most 7 ports in any 60 s window.
        events = [syn(i * 10, ATTACKER, TARGET, port) for i, port in enumerate(range(1, 31))]
        self.assertEqual(detect_port_scans(events), [])
        # ...but a wider window catches it (that's tuning).
        self.assertEqual(len(detect_port_scans(events, window_seconds=600)), 1)

    def test_repeated_same_port_is_not_a_scan(self):
        # Hammering ONE port (e.g. brute force on SSH) is a different attack.
        events = [syn(i * 0.1, ATTACKER, TARGET, 22) for i in range(100)]
        self.assertEqual(detect_port_scans(events), [])

    def test_threshold_boundary(self):
        just_below = [syn(i, ATTACKER, TARGET, p) for i, p in enumerate(range(1, 20))]  # 19 ports
        exactly = [syn(i, ATTACKER, TARGET, p) for i, p in enumerate(range(1, 21))]     # 20 ports
        self.assertEqual(detect_port_scans(just_below), [])
        self.assertEqual(len(detect_port_scans(exactly)), 1)


class AlertAndPipelineTests(unittest.TestCase):

    def test_alert_fields_and_jsonl(self):
        events = [syn(1_700_000_000 + i * 0.01, ATTACKER, TARGET, p) for i, p in enumerate(range(1, 151))]
        alert = build_alert(detect_port_scans(events)[0], "captures/demo.pcap")
        self.assertEqual(alert["severity"], "medium")
        self.assertEqual(alert["source_file"], "demo.pcap")
        self.assertIn(ATTACKER, alert["description"])
        with tempfile.TemporaryDirectory() as d:
            path = save_alerts([alert], d)
            with open(path, encoding="utf-8") as f:
                line = json.loads(f.readline())
            self.assertEqual(line["dest_ip"], TARGET)

    def test_full_pipeline_with_fake_reader(self):
        events = normal_browsing() + [syn(5 + i * 0.01, ATTACKER, TARGET, p) for i, p in enumerate(range(1, 101))]
        events.append(PacketEvent(ts=3, src=None, dst=None, proto="Non-IP"))
        with tempfile.TemporaryDirectory() as d:
            result = analyze_capture("fake.pcap", output_dir=d, log=lambda m: None,
                                     reader=lambda p: iter(events))
            self.assertEqual(len(result["alerts"]), 1)
            self.assertTrue(os.path.exists(result["alerts_file"]))
        self.assertIn("port scan", result["narration"].lower())
        self.assertEqual(result["summary"]["protocols"]["Non-IP"], 1)

    def test_clean_capture_narration(self):
        with tempfile.TemporaryDirectory() as d:
            result = analyze_capture("fake.pcap", output_dir=d, log=lambda m: None,
                                     reader=lambda p: iter(normal_browsing()))
        self.assertEqual(result["alerts"], [])
        self.assertIsNone(result["alerts_file"])
        self.assertIn("No threats detected", result["narration"])

    def test_empty_capture(self):
        self.assertEqual(summarize([])["packets"], 0)


if __name__ == "__main__":
    unittest.main()
