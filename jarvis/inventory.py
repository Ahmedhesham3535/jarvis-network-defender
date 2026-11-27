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

from .netinfo import is_random_mac, local_network, mac_vendor, normalize_mac, safe_text, scan_range


class Inventory:
    def __init__(self, path: str):
        self.path = path
        self.devices: Dict[str, Dict] = {}
        self.baseline = False
        self.lock = threading.RLock()     # the live sensor and the scan button may update at once
        self.load()

    # ------------------------------------------------------------------ storage

    def load(self) -> None:
        try:
            with open(self.path, encoding="utf-8") as f:
                data = json.load(f)
            self.devices = data.get("devices", {})
            self.baseline = bool(data.get("baseline"))
        except (OSError, ValueError):
            self.devices, self.baseline = {}, False

    def save(self) -> None:
        with self.lock:
            os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"baseline": self.baseline, "devices": self.devices}, f, indent=1)
            os.replace(tmp, self.path)      # never leave a half-written file

    # ------------------------------------------------------------------ updates

    def observe(self, mac: str, ip: Optional[str], ts: Optional[float] = None, hostname: Optional[str] = None,
                source: str = "scan") -> Optional[Dict]:
        """Record a sighting. Returns the device record if it is NEW (after the baseline), else None."""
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
        dev = self.devices.get(mac)
        if dev is None:
            dev = {"mac": mac, "ip": ip, "vendor": mac_vendor(mac), "random_mac": is_random_mac(mac),
                   "hostname": safe_text(hostname), "label": None, "first_seen": ts, "last_seen": ts,
                   "seen_by": source}
            self.devices[mac] = dev
            return dev if self.baseline else None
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
        return sorted((d for d in self.devices.values() if (d.get("last_seen") or 0) >= cutoff),
                      key=lambda d: _ip_sort_key(d.get("ip")))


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
            "time": now}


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
    if result["first_scan"]:
        text += " This is my first scan, so I'll remember these as your known devices."
    elif new:
        names = ", ".join(f"{describe_device(d, me)} at {d['ip']}" for d in new[:3])
        text += f" {len(new)} of them are new and I have never seen them before: {names}. Do you recognise them?"
    else:
        text += " No new devices since last time."
    return text
