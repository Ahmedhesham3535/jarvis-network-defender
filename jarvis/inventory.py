"""Who's on my Wi-Fi? - Jarvis's device inventory.

Jarvis remembers every device it has seen on your network (by MAC address) in
output/devices.json. The first scan is the BASELINE: everything found then counts as
"known". After that, any device Jarvis has never seen before is reported as NEW -
the same idea a SOC uses for asset inventory ("you can't protect what you don't know").

Nothing here sends traffic to the internet. The scan only asks devices on your own
private network "who has this IP?" (ARP), which is how every device on a LAN finds
its neighbours anyway.
"""

import json
import os
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Dict, List, Optional

from .netinfo import is_random_mac, local_network, mac_vendor, normalize_mac, safe_text, scan_range, wifi_ssid


LEARNING_SECONDS = 600            # on a network Jarvis doesn't know: learn devices for 10 minutes
LEGACY = "legacy"                 # devices saved before profiles existed (v0.9 and older)


class Inventory:
    """Device inventories, one per network ("profile").

    A laptop moves: home, university, a café, a friend's flat. Every one of those uses addresses
    like 192.168.1.x, so an IP can't tell them apart. The ROUTER'S MAC ADDRESS can: each
    network gets its own device list keyed by it, and the Wi-Fi name (SSID) is kept for display.

    On a network Jarvis has never seen, it spends LEARNING_SECONDS quietly learning who lives
    there - no "new device" alerts. Attack rules (scans, sweeps, brute force, ARP spoofing)
    are not part of this class and stay fully on everywhere.

    The rest of Jarvis keeps using .devices / .baseline / .observe() / .online(); they act on
    the ACTIVE network.
    """

    def __init__(self, path: str):
        self.path = path
        self.networks: Dict[str, Dict] = {}
        self.active_id: Optional[str] = None
        self.lock = threading.RLock()     # the live sensor and the scan button may update at once
        self.load()

    # ------------------------------------------------------------------ active profile

    @property
    def profile(self) -> Dict:
        with self.lock:
            if self.active_id not in self.networks:
                self.active_id = next(iter(self.networks), None)
                if self.active_id is None:      # nothing known yet: an empty placeholder
                    self.active_id = "pending"
                    self.networks["pending"] = _new_profile(None, None, None, None, time.time(), trusted=False)
                    self.networks["pending"]["learning_until"] = 0     # behave like before profiles
            return self.networks[self.active_id]

    @property
    def devices(self) -> Dict[str, Dict]:
        return self.profile["devices"]

    @property
    def baseline(self) -> bool:
        return bool(self.profile.get("baseline"))

    @baseline.setter
    def baseline(self, value: bool) -> None:
        self.profile["baseline"] = bool(value)

    def learning_left(self, now: Optional[float] = None) -> int:
        return max(0, int((self.profile.get("learning_until") or 0) - (now or time.time())))

    # ------------------------------------------------------------------ storage

    def load(self) -> None:
        try:
            with open(self.path, encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError):
            data = {}
        if "networks" in data:
            self.networks = data.get("networks") or {}
            self.active_id = data.get("active")
        elif data.get("devices"):
            # Saved before profiles existed: keep it as one trusted network until the router
            # we connect to turns out to be in it (see enter_network).
            legacy = _new_profile("Home", None, None, None, time.time(), trusted=True)
            legacy.update(devices=data["devices"], baseline=bool(data.get("baseline")), learning_until=0)
            self.networks, self.active_id = {LEGACY: legacy}, LEGACY
        else:
            self.networks, self.active_id = {}, None

    def save(self) -> None:
        with self.lock:
            os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
            networks = {k: v for k, v in self.networks.items() if k != "pending" or v["devices"]}
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"version": 2, "active": self.active_id, "networks": networks}, f, indent=1)
            os.replace(tmp, self.path)      # never leave a half-written file

    # ------------------------------------------------------------------ which network are we on?

    def enter_network(self, router_mac: Optional[str], ssid: Optional[str], gateway: Optional[str],
                      cidr: Optional[str], now: Optional[float] = None) -> Dict:
        """Switch to the profile for this network, creating it if needed.

        Returns {"status": ..., "profile": public view} where status is
          known      - a network we have a profile for
          new        - first visit: learning mode starts
          lookalike  - the Wi-Fi NAME of a trusted network, but a different router (possible evil twin)
        """
        now = now or time.time()
        router_mac = normalize_mac(router_mac) if router_mac else None
        ssid = safe_text(ssid, 64)
        key = router_mac or f"unknown:{gateway}:{cidr}"
        with self.lock:
            status = "known"
            if key not in self.networks:
                legacy = self.networks.get(LEGACY)
                if legacy is not None and router_mac and router_mac in legacy["devices"]:
                    self.networks[key] = self.networks.pop(LEGACY)       # the old list was this network
                else:
                    twin = next((p for p in self.networks.values()
                                 if ssid and p.get("trusted") and p.get("ssid") == ssid), None)
                    first_ever = not [k for k in self.networks if k != "pending"]
                    self.networks[key] = _new_profile(ssid, router_mac, gateway, cidr, now, trusted=first_ever)
                    status = "lookalike" if twin else "new"
            pending = self.networks.pop("pending", None)
            p = self.networks[key]
            if pending and pending["devices"] and not p["devices"]:
                p["devices"] = pending["devices"]           # sightings from before we knew the network
            p.update(router_mac=router_mac or p.get("router_mac"), gateway=gateway or p.get("gateway"),
                     cidr=cidr or p.get("cidr"), last_seen=now)
            if ssid and not p.get("ssid"):
                p["ssid"] = ssid
                if p.get("name", "").startswith("Network "):
                    p["name"] = ssid
            self.active_id = key
            return {"status": status, "profile": self.public_profile(now)}

    def guess_network(self, ssid: Optional[str], gateway: Optional[str], cidr: Optional[str]) -> None:
        """Before any ARP check (Guardian off): pick the profile that most likely matches, for display."""
        with self.lock:
            for key, p in self.networks.items():
                if p.get("gateway") == gateway and p.get("cidr") == cidr and (not ssid or p.get("ssid") == ssid):
                    self.active_id = key
                    return

    def trust(self, name: Optional[str] = None) -> Dict:
        with self.lock:
            p = self.profile
            p["trusted"] = True
            if name:
                p["name"] = safe_text(name, 40)
            p["learning_until"] = 0
            p["baseline"] = True
            return self.public_profile()

    def public_profile(self, now: Optional[float] = None) -> Dict:
        p = self.profile
        return {"name": p.get("name") or "Unknown network", "ssid": p.get("ssid"), "trusted": bool(p.get("trusted")),
                "router_mac": p.get("router_mac"), "learning_seconds": self.learning_left(now),
                "known_networks": len([k for k in self.networks if k != "pending"])}

    # ------------------------------------------------------------------ updates

    def observe(self, mac: str, ip: Optional[str], ts: Optional[float] = None, hostname: Optional[str] = None,
                source: str = "scan") -> Optional[Dict]:
        """Record a sighting. Returns the device record if it is NEW (after the baseline and
        the learning period), else None."""
        mac = normalize_mac(mac or "")
        try:
            multicast = int(mac.split(":")[0], 16) & 1
        except ValueError:
            return None
        if multicast or mac == "00:00:00:00:00:00" or len(mac) != 17:
            return None                     # broadcast / multicast / junk, not a real device
        ts = ts or time.time()
        with self.lock:
            return self._observe(mac, ip, ts, hostname, source)

    def _observe(self, mac, ip, ts, hostname, source):
        devices = self.devices
        dev = devices.get(mac)
        if dev is None:
            dev = {"mac": mac, "ip": ip, "vendor": mac_vendor(mac), "random_mac": is_random_mac(mac),
                   "hostname": safe_text(hostname), "label": None, "first_seen": ts, "last_seen": ts,
                   "seen_by": source}
            devices[mac] = dev
            learning = ts < (self.profile.get("learning_until") or 0)
            return dev if self.baseline and not learning else None
        dev["last_seen"] = max(ts, dev.get("last_seen") or ts)
        if ip:
            dev["ip"] = ip
        if hostname and not dev.get("hostname"):
            dev["hostname"] = safe_text(hostname)
        return None

    def label(self, mac: str, name: str) -> None:
        mac = normalize_mac(mac)
        if mac in self.devices:
            self.devices[mac]["label"] = safe_text(name)

    def online(self, since_seconds: float = 900) -> List[Dict]:
        cutoff = time.time() - since_seconds
        return sorted((d for d in list(self.devices.values()) if (d.get("last_seen") or 0) >= cutoff),
                      key=lambda d: _ip_sort_key(d.get("ip")))


def _new_profile(ssid, router_mac, gateway, cidr, now, trusted: bool) -> Dict:
    return {"name": ssid or (f"Network {cidr}" if cidr else "Unknown network"), "ssid": ssid,
            "router_mac": router_mac, "gateway": gateway, "cidr": cidr, "trusted": trusted,
            "first_seen": now, "last_seen": now, "baseline": False,
            "learning_until": 0 if trusted else now + LEARNING_SECONDS, "devices": {}}


def describe_device(dev: Dict, me: Optional[Dict] = None) -> str:
    """Human name for a device: your label > hostname > vendor > 'unknown device'."""
    if me and dev.get("mac") == me.get("mac"):
        return "this laptop"
    if me and dev.get("ip") and dev.get("ip") == me.get("gateway"):
        return "your router" + (f" ({dev['vendor']})" if dev.get("vendor") else "")
    name = dev.get("label") or dev.get("hostname") or dev.get("vendor")
    if not name:
        name = "phone or tablet (private MAC)" if dev.get("random_mac") else "unknown device"
    return name


def _ip_sort_key(ip: Optional[str]):
    try:
        return tuple(int(p) for p in (ip or "999.999.999.999").split("."))
    except ValueError:
        return (999,)


def _reverse_dns(ips: List[str], timeout: float = 2.0) -> Dict[str, str]:
    """Ask the router's DNS for device names (many home routers know them from DHCP)."""
    def lookup(ip):
        try:
            return ip, socket.gethostbyaddr(ip)[0]
        except OSError:
            return ip, None

    old = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        with ThreadPoolExecutor(max_workers=16) as pool:
            return {ip: name for ip, name in pool.map(lookup, ips) if name and name != ip}
    finally:
        socket.setdefaulttimeout(old)


def arp_sweep(cidr: str, iface, timeout: float = 2.0) -> List[Dict]:
    """Send one ARP 'who-has' to every address in the range and collect the answers."""
    from scapy.all import ARP, Ether, srp
    answered, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=cidr), iface=iface,
                      timeout=timeout, retry=1, inter=0.002, verbose=False)
    found = {}
    for _sent, reply in answered:
        found[reply.psrc] = normalize_mac(reply.hwsrc)
    return [{"ip": ip, "mac": mac} for ip, mac in found.items()]


def scan_network(inventory: Inventory, log: Callable[[str], None] = lambda _m: None) -> Dict:
    """Find every device on this laptop's private network and update the inventory."""
    net = local_network()
    target = scan_range(net["cidr"], net["ip"])
    log(f"Scanning {target} on {net['iface_name']} ({target.num_addresses - 2} addresses)…")
    found = arp_sweep(str(target), net["iface"])
    names = _reverse_dns([d["ip"] for d in found])
    now = time.time()
    net["ssid"] = wifi_ssid()
    router = next((d["mac"] for d in found if d["ip"] == net.get("gateway")), None)
    entered = inventory.enter_network(router, net["ssid"], net.get("gateway"), net.get("cidr"), now)

    first_scan = not inventory.baseline
    new = []
    if net["mac"]:
        inventory.observe(net["mac"], net["ip"], now, source="self")
    for d in found:
        dev = inventory.observe(d["mac"], d["ip"], now, hostname=names.get(d["ip"]))
        if dev:
            new.append(dev)
    inventory.baseline = True
    inventory.save()

    present = {d["mac"] for d in found} | ({net["mac"]} if net["mac"] else set())
    devices = sorted((inventory.devices[m] for m in present if m in inventory.devices),
                     key=lambda d: _ip_sort_key(d.get("ip")))
    return {"network": net, "range": str(target), "devices": devices, "new": new, "first_scan": first_scan,
            "time": now, "entered": entered}


def summarize_scan(result: Dict) -> str:
    """What Jarvis says after a scan."""
    me, devices, new = result["network"], result["devices"], result["new"]
    others = [d for d in devices if d.get("mac") != me.get("mac")]
    phones = sum(1 for d in others if d.get("random_mac"))
    has_router = any(d.get("ip") == me.get("gateway") for d in devices)
    text = (f"I found {len(devices)} devices on your network"
            + (", including this laptop and your router." if has_router else ", including this laptop."))
    if phones:
        text += f" {phones} use private random addresses, which is normal for phones and tablets."
    entered = result.get("entered") or {}
    if entered.get("status") == "new" and not entered["profile"]["trusted"]:
        text += (" I don't know this network yet, so I'm learning its devices for the next 10 minutes."
                 " Attack detection stays fully on.")
    elif result["first_scan"]:
        text += " This is my first scan, so I'll remember these as your known devices."
    elif new:
        names = ", ".join(f"{describe_device(d, me)} at {d['ip']}" for d in new[:3])
        text += f" {len(new)} of them are new and I have never seen them before: {names}. Do you recognise them?"
    else:
        text += " No new devices since last time."
    return text
