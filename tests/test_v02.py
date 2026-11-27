"""Tests for v0.2: parsers, detailed summary, observations, report safety, assistant."""

import os
import tempfile
import unittest

from jarvis.analyzer import analyze_capture, briefing, observe, status_of, summarize
from jarvis.assistant import match_intent, respond
from jarvis.models import PacketEvent
from jarvis.parsers import clean_hostname, parse_http_request, parse_tls_sni
from jarvis.report import render_html

LAPTOP = "192.168.1.7"


def client_hello(hostname: str) -> bytes:
    """Build a minimal but valid TLS ClientHello carrying an SNI extension."""
    name = hostname.encode()
    sni_entry = b"\x00" + len(name).to_bytes(2, "big") + name
    sni_list = len(sni_entry).to_bytes(2, "big") + sni_entry
    sni_ext = b"\x00\x00" + len(sni_list).to_bytes(2, "big") + sni_list
    other_ext = b"\x00\x0b\x00\x02\x01\x00"                 # ec_point_formats, before SNI
    extensions = other_ext + sni_ext
    body = (b"\x03\x03" + b"\x11" * 32 + b"\x00"            # version, random, empty session id
            + b"\x00\x02\x13\x01" + b"\x01\x00"              # one cipher suite, null compression
            + len(extensions).to_bytes(2, "big") + extensions)
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake


def ev(ts, src, dst, proto="TCP", sport=50000, dport=443, flags="PA", length=100, **kw):
    return PacketEvent(ts=ts, src=src, dst=dst, proto=proto, sport=sport, dport=dport,
                       flags=flags, length=length, **kw)


def browsing_session():
    return [
        ev(0, LAPTOP, "8.8.8.8", "UDP", 53001, 53, None, 70, dns_query="github.com"),
        ev(0.1, "8.8.8.8", LAPTOP, "UDP", 53, 53001, None, 90),
        ev(0.2, LAPTOP, "140.82.121.4", tls_sni="github.com", length=600),
        ev(0.3, "140.82.121.4", LAPTOP, sport=443, dport=50000, length=1400),
        ev(0.4, LAPTOP, "93.184.215.14", dport=80, http_host="neverssl.com", http_request="GET /login"),
        ev(0.5, LAPTOP, "192.168.1.20", dport=3389, length=200),
    ]


class ParserTests(unittest.TestCase):

    def test_sni_extracted(self):
        self.assertEqual(parse_tls_sni(client_hello("www.Example.com")), "www.example.com")

    def test_sni_garbage_is_safe(self):
        for junk in (b"", b"\x16\x03", b"\x16\x03\x01\x00\x05\x01\xff\xff", b"GET / HTTP/1.1", os.urandom(300)):
            self.assertIsNone(parse_tls_sni(junk))

    def test_sni_rejects_injection(self):
        self.assertIsNone(parse_tls_sni(client_hello("<script>alert(1)</script>")))

    def test_http_request(self):
        payload = b"GET /login?u=a HTTP/1.1\r\nHost: NeverSSL.com:80\r\nUser-Agent: x\r\n\r\n"
        self.assertEqual(parse_http_request(payload), ("neverssl.com", "GET /login?u=a"))
        self.assertIsNone(parse_http_request(b"\x16\x03\x01 not http"))

    def test_clean_hostname(self):
        self.assertEqual(clean_hostname("Google.com."), "google.com")
        self.assertIsNone(clean_hostname("bad host"))


class SummaryTests(unittest.TestCase):

    def setUp(self):
        self.events = browsing_session()
        self.s = summarize(self.events)

    def test_details(self):
        self.assertEqual(self.s["https_sites"], [("github.com", 1)])
        self.assertEqual(self.s["dns_domains"], [("github.com", 1)])
        self.assertEqual(self.s["http_requests"], [("neverssl.com", "GET /login")])
        self.assertEqual(self.s["likely_this_device"], LAPTOP)
        self.assertEqual(self.s["external_ips"], 3)
        self.assertIn("HTTPS (encrypted web)", dict(self.s["services"]))
        self.assertTrue(self.s["conversations"])

    def test_observations_and_status(self):
        notes = observe(self.events, self.s)
        titles = [n["title"] for n in notes]
        self.assertIn("Unencrypted web traffic (HTTP)", titles)
        self.assertIn("Remote access / file sharing seen", titles)
        self.assertEqual(status_of([], notes), "AMBER")
        self.assertEqual(status_of([], []), "GREEN")

    def test_briefing_mentions_sites(self):
        text = briefing(self.s, [], observe(self.events, self.s), "AMBER")
        self.assertIn("github.com", text)
        self.assertIn("Unencrypted web traffic", text)


class ReportTests(unittest.TestCase):

    def test_report_escapes_untrusted_values(self):
        events = browsing_session() + [ev(1, LAPTOP, "93.184.215.14", dport=80,
                                          http_host="evil.com", http_request='GET /"><script>alert(1)</script>')]
        with tempfile.TemporaryDirectory() as d:
            result = analyze_capture("<img src=x onerror=alert(1)>.pcap", output_dir=d, log=lambda m: None,
                                     reader=lambda p: iter(events))
            with open(result["report_file"], encoding="utf-8") as f:
                html_text = f.read()
        self.assertNotIn("<script>alert(1)</script>", html_text)
        self.assertNotIn("<img src=x", html_text)
        self.assertIn("&lt;script&gt;", html_text)
        self.assertIn("Content-Security-Policy", html_text)

    def test_empty_capture_report(self):
        with tempfile.TemporaryDirectory() as d:
            result = analyze_capture("empty.pcap", output_dir=d, log=lambda m: None, reader=lambda p: iter([]))
            self.assertTrue(os.path.exists(result["report_file"]))
        self.assertIn("empty", result["briefing"])
        render_html(result)


class AssistantTests(unittest.TestCase):

    def setUp(self):
        with tempfile.TemporaryDirectory() as d:
            self.result = analyze_capture("x.pcap", output_dir=d, log=lambda m: None,
                                          reader=lambda p: iter(browsing_session()), make_report=False)

    def test_intents(self):
        self.assertEqual(match_intent("explain alert 2"), "explain")
        self.assertEqual(match_intent("was there a port scan?"), "alerts")
        self.assertEqual(match_intent("brief me"), "briefing")
        self.assertEqual(match_intent("open report"), "open_report")
        self.assertEqual(match_intent("what websites did I visit"), "websites")
        self.assertEqual(match_intent("analyze a new capture"), "analyze")
        self.assertIsNone(match_intent("rm -rf /"))

    def test_answers_use_the_analysis(self):
        self.assertIn("github.com", respond("websites", self.result).text)
        self.assertIn(LAPTOP, respond("top talkers", self.result).text)
        self.assertIn("No threats", respond("alerts", self.result).text)
        self.assertEqual(respond("brief me", self.result).action, "open_report")

    def test_needs_analysis_first(self):
        self.assertIn("haven't analyzed", respond("websites", None).text)
        self.assertEqual(respond("analyze", None).action, "analyze")

    def test_unknown_text_is_never_an_action(self):
        reply = respond("delete all my files", self.result)
        self.assertIsNone(reply.action)


if __name__ == "__main__":
    unittest.main()
