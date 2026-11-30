"""Per-network profiles: each network keeps its own device list."""

import json
import os
import tempfile
import unittest

from jarvis.inventory import LEARNING_SECONDS, Inventory

HOME_ROUTER = "88:74:77:ee:67:64"
CAFE_ROUTER = "d4:6b:a6:dc:5a:72"
LAPTOP = "e0:0a:f6:9f:2a:af"
T0 = 1_800_000_000.0


def inv(path=None):
    return Inventory(path or os.path.join(tempfile.mkdtemp(), "devices.json"))


class ProfileTests(unittest.TestCase):

    def home(self, i, t=T0):
        i.enter_network(HOME_ROUTER, "HomeNet", "192.168.1.1", "192.168.1.0/24", t)

    def test_first_network_is_trusted_home(self):
        i = inv()
        r = i.enter_network(HOME_ROUTER, "HomeNet", "192.168.1.1", "192.168.1.0/24", T0)
        self.assertEqual(r["status"], "new")
        self.assertTrue(r["profile"]["trusted"])
        self.assertEqual(r["profile"]["learning_seconds"], 0)
        self.assertEqual(r["profile"]["name"], "HomeNet")

    def test_other_network_has_its_own_devices_and_learns_quietly(self):
        i = inv()
        self.home(i)
        i.observe(HOME_ROUTER, "192.168.1.1", T0)
        i.baseline = True
        r = i.enter_network(CAFE_ROUTER, "CafeWiFi", "192.168.1.1", "192.168.1.0/24", T0 + 100)
        self.assertEqual(r["status"], "new")
        self.assertFalse(r["profile"]["trusted"])
        self.assertEqual(i.devices, {})                              # home devices don't leak in
        i.baseline = True
        self.assertIsNone(i.observe(CAFE_ROUTER, "192.168.1.1", T0 + 101))        # learning: no alert
        self.assertIsNone(i.observe("a8:a2:37:0f:80:24", "192.168.1.8", T0 + 300))
        later = T0 + 100 + LEARNING_SECONDS + 1
        self.assertIsNotNone(i.observe("10:20:30:40:50:60", "192.168.1.9", later))  # after learning: alert

    def test_coming_home_switches_back(self):
        i = inv()
        self.home(i)
        i.observe("10:20:30:40:50:60", "192.168.1.9", T0)
        i.enter_network(CAFE_ROUTER, "CafeWiFi", "192.168.1.1", "192.168.1.0/24", T0 + 50)
        r = i.enter_network(HOME_ROUTER, "HomeNet", "192.168.1.1", "192.168.1.0/24", T0 + 99)
        self.assertEqual(r["status"], "known")
        self.assertIn("10:20:30:40:50:60", i.devices)
        self.assertEqual(r["profile"]["known_networks"], 2)

    def test_evil_twin_same_name_different_router(self):
        i = inv()
        self.home(i)
        r = i.enter_network("02:de:ad:be:ef:01", "HomeNet", "192.168.1.1", "192.168.1.0/24", T0 + 10)
        self.assertEqual(r["status"], "lookalike")
        self.assertFalse(r["profile"]["trusted"])

    def test_untrusted_name_reuse_is_not_evil_twin(self):
        i = inv()
        self.home(i)
        i.enter_network(CAFE_ROUTER, "CafeWiFi", "192.168.1.1", "192.168.1.0/24", T0 + 10)
        r = i.enter_network("02:de:ad:be:ef:01", "CafeWiFi", "10.0.0.1", "10.0.0.0/24", T0 + 20)
        self.assertEqual(r["status"], "new")          # a café's second access point: not our network

    def test_trust_ends_learning(self):
        i = inv()
        self.home(i)
        i.enter_network(CAFE_ROUTER, None, "192.168.1.1", "192.168.1.0/24", T0)
        p = i.trust("Uni")
        self.assertTrue(p["trusted"])
        self.assertEqual(p["name"], "Uni")
        self.assertEqual(p["learning_seconds"], 0)

    def test_saved_and_reloaded(self):
        path = os.path.join(tempfile.mkdtemp(), "devices.json")
        i = inv(path)
        self.home(i)
        i.observe(LAPTOP, "192.168.1.2", T0)
        i.enter_network(CAFE_ROUTER, "CafeWiFi", "192.168.1.1", "192.168.1.0/24", T0 + 5)
        i.save()
        j = inv(path)
        self.assertEqual(j.active_id, CAFE_ROUTER)
        self.assertEqual(set(j.networks), {HOME_ROUTER, CAFE_ROUTER})
        self.assertIn(LAPTOP, j.networks[HOME_ROUTER]["devices"])

    def test_old_file_becomes_home_when_its_router_answers(self):
        path = os.path.join(tempfile.mkdtemp(), "devices.json")
        with open(path, "w") as f:
            json.dump({"baseline": True, "devices": {
                HOME_ROUTER: {"mac": HOME_ROUTER, "ip": "192.168.1.1"},
                "10:20:30:40:50:60": {"mac": "10:20:30:40:50:60", "ip": "192.168.1.9"}}}, f)
        i = inv(path)
        self.assertEqual(len(i.devices), 2)                                  # shown before any check
        r = i.enter_network(HOME_ROUTER, "HomeNet", "192.168.1.1", "192.168.1.0/24", T0)
        self.assertEqual(r["status"], "known")
        self.assertTrue(r["profile"]["trusted"])
        self.assertEqual(r["profile"]["name"], "Home")
        self.assertTrue(i.baseline)
        self.assertEqual(list(i.networks), [HOME_ROUTER])

    def test_old_file_kept_when_on_another_network(self):
        path = os.path.join(tempfile.mkdtemp(), "devices.json")
        with open(path, "w") as f:
            json.dump({"baseline": True, "devices": {HOME_ROUTER: {"mac": HOME_ROUTER, "ip": "192.168.1.1"}}}, f)
        i = inv(path)
        r = i.enter_network(CAFE_ROUTER, "CafeWiFi", "192.168.1.1", "192.168.1.0/24", T0)
        self.assertEqual(r["status"], "new")
        self.assertFalse(r["profile"]["trusted"])
        self.assertIn("legacy", i.networks)                                  # home list waits for home

    def test_hostile_ssid_is_cleaned(self):
        i = inv()
        r = i.enter_network(HOME_ROUTER, "Evil\x1b[31m\nNet" + "A" * 200, "192.168.1.1", "192.168.1.0/24", T0)
        self.assertNotIn("\x1b", r["profile"]["name"])
        self.assertNotIn("\n", r["profile"]["name"])
        self.assertLessEqual(len(r["profile"]["name"]), 64)


class GuardianNetworkTests(unittest.TestCase):
    """Guardian's network handling without capturing packets."""

    def make(self, inventory, found, ssid):
        from jarvis import guardian as g
        alerts, events = [], []
        gd = g.Guardian(inventory, on_alert=alerts.append, on_network=events.append)
        gd.net = {"ip": "192.168.1.2", "mac": LAPTOP, "gateway": "192.168.1.1", "cidr": "192.168.1.0/24",
                  "iface": "wifi", "ssid": ssid}
        gd.detector = g.LiveDetector(inventory, gd.net)
        self._orig = g.arp_sweep
        g.arp_sweep = lambda cidr, iface: found
        self.addCleanup(setattr, g, "arp_sweep", self._orig)
        return gd, alerts, events

    def test_evil_twin_alert_raised(self):
        i = inv()
        i.enter_network(HOME_ROUTER, "HomeNet", "192.168.1.1", "192.168.1.0/24", T0)
        i.baseline = True
        gd, alerts, events = self.make(i, [{"ip": "192.168.1.1", "mac": "02:de:ad:be:ef:01"}], "HomeNet")
        gd._sweep(initial=True)
        self.assertEqual(events[0]["status"], "lookalike")
        twin = [a for a in alerts if a["mitre_technique"] == "T1557.004"]
        self.assertEqual(len(twin), 1)
        self.assertEqual(twin[0]["severity"], "medium")
        self.assertFalse([a for a in alerts if a["mitre_technique"] == "T1200"])   # learning, no device noise

    def test_unknown_network_gives_no_new_device_alerts(self):
        i = inv()
        i.enter_network(HOME_ROUTER, "HomeNet", "192.168.1.1", "192.168.1.0/24", T0)
        i.baseline = True
        found = [{"ip": "192.168.1.1", "mac": CAFE_ROUTER}, {"ip": "192.168.1.8", "mac": "a8:a2:37:0f:80:24"}]
        gd, alerts, events = self.make(i, found, "FriendsWiFi")
        gd._sweep(initial=True)
        self.assertEqual(events[0]["status"], "new")
        self.assertEqual(alerts, [])
        self.assertEqual(gd.detector._trusted_gateway_mac, CAFE_ROUTER)

    def test_home_network_still_flags_strangers(self):
        i = inv()
        i.enter_network(HOME_ROUTER, "HomeNet", "192.168.1.1", "192.168.1.0/24", T0)
        i.observe(HOME_ROUTER, "192.168.1.1", T0)
        i.baseline = True
        found = [{"ip": "192.168.1.1", "mac": HOME_ROUTER}, {"ip": "192.168.1.66", "mac": "00:0c:29:11:22:33"}]
        gd, alerts, events = self.make(i, found, "HomeNet")
        gd._sweep(initial=True)
        self.assertEqual(events[0]["status"], "known")
        self.assertEqual([a["mitre_technique"] for a in alerts], ["T1200"])


if __name__ == "__main__":
    unittest.main()
