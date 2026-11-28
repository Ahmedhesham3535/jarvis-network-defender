"""Tests for v0.6: device inventory, live detector (port scan, ARP spoofing, new devices), Guardian packet handling."""

import os
import tempfile
import unittest

from jarvis.assistant import match_intent, respond
from jarvis.guardian import Guardian, LiveDetector
from jarvis.inventory import Inventory, describe_device, summarize_scan
from jarvis.models import PacketEvent
from jarvis.netinfo import is_random_mac, safe_text, scan_range

try:
    import scapy  # noqa: F401
    HAVE_SCAPY = True
except ImportError:
    HAVE_SCAPY = False

ME = {"ip": "192.168.1.10", "mac": "aa:aa:aa:aa:aa:10", "gateway": "192.168.1.1", "cidr": "192.168.1.0/24"}
ROUTER = "00:11:22:33:44:01"
ATTACKER = "00:de:ad:be:ef:66"


def new_inventory(baseline=True):
    path = os.path.join(tempfile.mkdtemp(), "devices.json")
    inv = Inventory(path)
    inv.observe(ROUTER, "192.168.1.1", 1000)
    inv.observe(ME["mac"], ME["ip"], 1000)
    inv.baseline = baseline
    return inv


class NetInfoTests(unittest.TestCase):

    def test_random_mac(self):
        self.assertTrue(is_random_mac("da:a1:19:00:00:01"))   # 'a' in 2nd digit -> locally administered
        self.assertTrue(is_random_mac("02:00:00:00:00:01"))
        self.assertFalse(is_random_mac("00:11:22:33:44:55"))
        self.assertFalse(is_random_mac("garbage"))

    def test_scan_range_only_private_and_small(self):
        self.assertEqual(str(scan_range("192.168.1.0/24")), "192.168.1.0/24")
        with self.assertRaises(ValueError):
            scan_range("8.8.8.0/24")                       # public: refused
        self.assertEqual(str(scan_range("10.0.0.0/8", "10.4.5.6")), "10.4.5.0/24")   # too big: narrowed
        with self.assertRaises(ValueError):
            scan_range("10.0.0.0/8")

    def test_safe_text_strips_control_chars(self):
        self.assertEqual(safe_text("evil\x1b[31mname\n"), "evil[31mname")
        self.assertEqual(len(safe_text("x" * 200)), 40)

    @unittest.skipUnless(HAVE_SCAPY, "scapy not installed")
    def test_vendor_lookup(self):
        from jarvis.netinfo import mac_vendor
        self.assertIn("Raspberry", mac_vendor("d8:3a:dd:12:34:56") or "")
        self.assertIsNone(mac_vendor("da:a1:19:00:00:01"))    # random MAC has no vendor


class InventoryTests(unittest.TestCase):

    def test_first_scan_is_baseline_then_new_devices_flagged(self):
        inv = new_inventory(baseline=False)
        self.assertIsNone(inv.observe("00:11:22:33:44:99", "192.168.1.99"))   # before baseline: not "new"
        inv.baseline = True
        self.assertIsNone(inv.observe("00:11:22:33:44:99", "192.168.1.99"))   # known now
        new = inv.observe("00:11:22:33:44:77", "192.168.1.77")
        self.assertEqual(new["ip"], "192.168.1.77")

    def test_ignores_broadcast_and_multicast(self):
        inv = new_inventory()
        self.assertIsNone(inv.observe("ff:ff:ff:ff:ff:ff", "192.168.1.255"))
        self.assertIsNone(inv.observe("01:00:5e:00:00:fb", "224.0.0.251"))
        self.assertNotIn("01:00:5e:00:00:fb", inv.devices)

    def test_save_and_load(self):
        inv = new_inventory()
        inv.label(ROUTER, "Home router")
        inv.save()
        again = Inventory(inv.path)
        self.assertTrue(again.baseline)
        self.assertEqual(again.devices[ROUTER]["label"], "Home router")

    def test_describe_and_summary(self):
        inv = new_inventory()
        self.assertEqual(describe_device(inv.devices[ME["mac"]], ME), "this laptop")
        self.assertTrue(describe_device(inv.devices[ROUTER], ME).startswith("your router"))
        phone = {"mac": "da:00:00:00:00:01", "random_mac": True}
        self.assertIn("phone", describe_device(phone, ME))
        result = {"network": ME, "devices": list(inv.devices.values()), "new": [], "first_scan": True}
        self.assertIn("first scan", summarize_scan(result))


class LiveDetectorTests(unittest.TestCase):

    def setUp(self):
        self.inv = new_inventory()
        self.det = LiveDetector(self.inv, ME)
        self.det.trust_gateway(ROUTER)

    def test_live_port_scan_alerts_once(self):
        alerts = []
        for port in range(1, 60):
            alerts += self.det.feed_event(PacketEvent(ts=2000 + port * 0.01, src="192.168.1.66", dst=ME["ip"],
                                                      proto="TCP", sport=40000, dport=port, flags="S"))
        self.assertEqual(len(alerts), 1)                      # cooldown: one alert, not 40
        self.assertEqual(alerts[0]["mitre_technique"], "T1046")
        self.assertEqual(alerts[0]["detected_by"], "Jarvis Guardian")

    def test_growing_scan_escalates(self):
        alerts = []
        for port in range(1, 700):                      # a big nmap scan: 700 ports in ~7 s
            alerts += self.det.feed_event(PacketEvent(ts=2000 + port * 0.01, src="192.168.1.66", dst=ME["ip"],
                                                      proto="TCP", sport=40000, dport=port, flags="S"))
        self.assertEqual([a["severity"] for a in alerts], ["low", "medium", "high"])
        self.assertEqual([a["escalated"] for a in alerts], [False, True, True])
        self.assertIn("Escalated to HIGH", alerts[-1]["description"])

    def test_scan_is_never_re_alerted_lower(self):
        alerts = []
        for port in range(1, 150):                      # medium-sized scan...
            alerts += self.det.feed_event(PacketEvent(ts=2000 + port * 0.01, src="192.168.1.66", dst=ME["ip"],
                                                      proto="TCP", sport=40000, dport=port, flags="S"))
        for port in range(1, 30):                       # ...then a small one 2 minutes later (same campaign)
            alerts += self.det.feed_event(PacketEvent(ts=2120 + port * 0.01, src="192.168.1.66", dst=ME["ip"],
                                                      proto="TCP", sport=40000, dport=port, flags="S"))
        self.assertEqual([a["severity"] for a in alerts], ["low", "medium"])

    def test_new_scan_after_long_quiet_gets_its_own_alert(self):
        alerts = []
        for port in range(1, 150):
            alerts += self.det.feed_event(PacketEvent(ts=2000 + port * 0.01, src="192.168.1.66", dst=ME["ip"],
                                                      proto="TCP", sport=40000, dport=port, flags="S"))
        for port in range(1, 30):                       # an hour later: a new, smaller scan
            alerts += self.det.feed_event(PacketEvent(ts=5600 + port * 0.01, src="192.168.1.66", dst=ME["ip"],
                                                      proto="TCP", sport=40000, dport=port, flags="S"))
        self.assertEqual([a["severity"] for a in alerts], ["low", "medium", "low"])
        self.assertFalse(alerts[-1]["escalated"])

    def test_normal_browsing_is_not_a_scan(self):
        alerts = []
        for i in range(200):
            alerts += self.det.feed_event(PacketEvent(ts=2000 + i, src=ME["ip"], dst="142.250.1.1", proto="TCP",
                                                      sport=50000 + i, dport=443, flags="S"))
        self.assertEqual(alerts, [])

    def test_arp_spoofing_of_router(self):
        self.assertEqual(self.det.feed_arp(3000, "192.168.1.1", ROUTER), [])        # real router: fine
        alerts = self.det.feed_arp(3001, "192.168.1.1", ATTACKER)                   # someone else claims it
        spoof = [a for a in alerts if a["rule"] == "ARP spoofing"]
        self.assertEqual(len(spoof), 1)
        self.assertEqual(spoof[0]["severity"], "high")
        self.assertEqual(spoof[0]["mitre_technique"], "T1557.002")
        # repeated spoof packets don't flood
        self.assertEqual([a for a in self.det.feed_arp(3002, "192.168.1.1", ATTACKER) if a["rule"] == "ARP spoofing"],
                         [])

    def test_attacker_is_also_a_new_device(self):
        alerts = self.det.feed_arp(3001, "192.168.1.1", ATTACKER)
        self.assertIn("New device on the network", [a["rule"] for a in alerts])

    def test_ip_reassignment_after_a_while_is_normal(self):
        self.det.feed_arp(1000, "192.168.1.50", "00:11:22:33:44:50")
        alerts = self.det.feed_arp(1000 + 3600, "192.168.1.50", "00:11:22:33:44:51")   # an hour later
        self.assertNotIn("ARP change (possible spoofing)", [a["rule"] for a in alerts])

    def test_quick_ip_flip_is_suspicious(self):
        self.det.feed_arp(1000, "192.168.1.50", "00:11:22:33:44:50")
        alerts = self.det.feed_arp(1010, "192.168.1.50", "00:11:22:33:44:51")
        self.assertIn("ARP change (possible spoofing)", [a["rule"] for a in alerts])

    def test_network_sweep_detected(self):
        phone = "da:11:22:33:44:55"
        alerts = []
        for i in range(2, 60):
            alerts += self.det.feed_arp(5000 + i * 0.1, "192.168.1.9", phone, op=1, target=f"192.168.1.{i}")
        sweep = [a for a in alerts if a["rule"] == "Network sweep (host discovery)"]
        self.assertEqual(len(sweep), 1)                 # cooldown: one alert per sweep
        self.assertEqual(sweep[0]["mitre_technique"], "T1018")
        self.assertEqual(sweep[0]["distinct_targets"], 30)

    def test_normal_arp_is_not_a_sweep(self):
        alerts = []
        for i in range(200):                            # a device asking for the router again and again
            alerts += self.det.feed_arp(6000 + i, "192.168.1.9", "da:11:22:33:44:55", op=1, target="192.168.1.1")
        self.assertNotIn("Network sweep (host discovery)", [a["rule"] for a in alerts])

    def test_own_and_router_sweeps_ignored(self):
        alerts = []
        for i in range(2, 100):
            alerts += self.det.feed_arp(7000, ME["ip"], ME["mac"], op=1, target=f"192.168.1.{i}")
            alerts += self.det.feed_arp(7000, "192.168.1.1", ROUTER, op=1, target=f"192.168.1.{i}")
        self.assertNotIn("Network sweep (host discovery)", [a["rule"] for a in alerts])

    def test_new_device_alert(self):
        alerts = self.det.feed_device(4000, "00:11:22:33:44:88", "192.168.1.88", hostname="Galaxy-S24")
        self.assertEqual(alerts[0]["rule"], "New device on the network")
        self.assertIn("Galaxy-S24", alerts[0]["description"])
        self.assertEqual(self.det.feed_device(4001, "00:11:22:33:44:88", "192.168.1.88"), [])   # only once


@unittest.skipUnless(HAVE_SCAPY, "scapy not installed")
class GuardianPacketTests(unittest.TestCase):
    """Real scapy packets through Guardian._handle (the same path live capture uses)."""

    def setUp(self):
        self.inv = new_inventory()
        self.alerts = []
        self.g = Guardian(self.inv, on_alert=self.alerts.append)
        self.g.net = ME
        self.g.detector = LiveDetector(self.inv, ME)
        self.g.detector.trust_gateway(ROUTER)

    def test_arp_spoof_packet(self):
        from scapy.all import ARP, Ether
        pkt = Ether(src=ATTACKER, dst="ff:ff:ff:ff:ff:ff") / ARP(op=2, psrc="192.168.1.1", hwsrc=ATTACKER,
                                                                 pdst=ME["ip"])
        pkt.time = 5000
        self.g._handle(pkt)
        self.assertIn("ARP spoofing", [a["rule"] for a in self.alerts])

    def test_arp_sweep_packets(self):
        from scapy.all import ARP, Ether
        phone = "da:11:22:33:44:56"
        for i in range(2, 50):
            pkt = Ether(src=phone, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, psrc="192.168.1.9", hwsrc=phone,
                                                                  pdst=f"192.168.1.{i}")
            pkt.time = 8000 + i * 0.05
            self.g._handle(pkt)
        self.assertIn("Network sweep (host discovery)", [a["rule"] for a in self.alerts])

    def test_syn_scan_packets(self):
        from scapy.all import IP, TCP, Ether
        for port in range(20, 50):
            pkt = Ether() / IP(src="192.168.1.66", dst=ME["ip"]) / TCP(sport=4444, dport=port, flags="S")
            pkt.time = 6000 + port * 0.01
            self.g._handle(pkt)
        self.assertEqual([a["rule"] for a in self.alerts], ["Port scan"])

    def test_dhcp_new_device_with_hostname(self):
        from scapy.all import BOOTP, DHCP, IP, UDP, Ether
        mac = "00:11:22:33:44:aa"
        pkt = (Ether(src=mac) / IP(src="0.0.0.0", dst="255.255.255.255") / UDP(sport=68, dport=67)
               / BOOTP(chaddr=bytes.fromhex(mac.replace(":", "")) + b"\0" * 10)
               / DHCP(options=[("message-type", "request"), ("hostname", b"Ahmeds-iPad"), "end"]))
        pkt.time = 7000
        self.g._handle(pkt)
        self.assertEqual(self.alerts[0]["rule"], "New device on the network")
        self.assertEqual(self.inv.devices[mac]["hostname"], "Ahmeds-iPad")

    def test_garbage_packet_does_not_crash(self):
        from scapy.all import Raw
        pkt = Raw(b"\x00\x01")
        pkt.time = 1
        self.g._handle(pkt)
        self.assertEqual(self.g.packets, 1)


class NoiseTests(unittest.TestCase):

    def test_noise_words_ignored(self):
        from jarvis.ears import is_noise
        self.assertTrue(is_noise("the"))
        self.assertTrue(is_noise("uh the"))
        self.assertTrue(is_noise(""))
        self.assertFalse(is_noise("scan my network"))
        self.assertFalse(is_noise("stop"))


class NetworkCommandTests(unittest.TestCase):

    def test_commands(self):
        self.assertEqual(match_intent("jarvis who is on my wifi"), "scan_network")
        self.assertEqual(match_intent("guardian on"), "guardian_on")
        self.assertEqual(match_intent("watch my network"), "guardian_on")
        self.assertEqual(match_intent("stop watching"), "guardian_off")     # not the generic "stop"
        self.assertEqual(match_intent("stop"), "stop")
        self.assertNotEqual(match_intent("how do I stop a port scan on my network"), "scan_network")
        self.assertEqual(respond("scan my network", None).action, "scan_network")


if __name__ == "__main__":
    unittest.main()
