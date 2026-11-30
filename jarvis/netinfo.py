"""Facts about the network this laptop is on: its IP, the router, the subnet, MAC vendors.

Safety rule built in: Jarvis only ever scans PRIVATE networks (home/lab ranges like
192.168.x.x) and at most 1024 addresses. It will not scan the internet or someone
else's big network by accident.
"""

import ipaddress
import os
import re
import subprocess
from typing import Dict, Optional

MAX_SCAN_HOSTS = 1024
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def normalize_mac(mac: str) -> str:
    return mac.strip().lower().replace("-", ":")


def is_random_mac(mac: str) -> bool:
    """Phones and laptops use a random ("private") MAC per Wi-Fi network for privacy.
    You can recognise one: the second hex digit is 2, 6, A or E (the 'locally administered' bit)."""
    try:
        return bool(int(normalize_mac(mac).split(":")[0], 16) & 0b10)
    except (ValueError, IndexError):
        return False


def mac_vendor(mac: str) -> Optional[str]:
    """Who made this network card? Uses the IEEE vendor list that ships with scapy."""
    if is_random_mac(mac):
        return None
    try:
        from scapy.all import conf
        short, long_name = conf.manufdb.lookup(normalize_mac(mac))
        name = long_name or short
        return name if name and not re.fullmatch(r"[0-9a-f:]+", name.lower()) else None
    except Exception:
        return None


def safe_text(text: Optional[str], limit: int = 40) -> Optional[str]:
    """Hostnames come from the network, so an attacker controls them. Strip control
    characters and cut them short before showing or speaking them."""
    if not text:
        return None
    return _CONTROL.sub("", str(text)).strip()[:limit] or None


def scan_range(cidr: str, my_ip: Optional[str] = None) -> ipaddress.IPv4Network:
    """The range Jarvis is allowed to scan. Raises ValueError for anything that isn't a
    small private network. A very big private network is narrowed to the /24 around us."""
    net = ipaddress.ip_network(cidr, strict=False)
    if net.version != 4 or not net.is_private or net.is_loopback or net.is_link_local:
        raise ValueError(f"{net} is not a private home/lab network - Jarvis won't scan it.")
    if net.num_addresses > MAX_SCAN_HOSTS:
        if not my_ip:
            raise ValueError(f"{net} is too big to scan safely (max {MAX_SCAN_HOSTS} addresses).")
        net = ipaddress.ip_network(f"{my_ip}/24", strict=False)
    return net


def wifi_ssid() -> Optional[str]:
    """Name of the Wi-Fi network this laptop is connected to (Windows), or None (cable / unknown).
    The name is chosen by whoever runs the access point, so it is treated as untrusted text."""
    if os.name != "nt":
        return None
    try:
        out = subprocess.run(["netsh", "wlan", "show", "interfaces"], capture_output=True, timeout=5,
                             creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    text = out.decode("utf-8", "replace") if isinstance(out, bytes) else str(out)
    connected = re.search(r"^\s*State\s*:\s*connected\s*$", text, re.M | re.I)
    m = re.search(r"^\s*SSID\s*:\s*(.+?)\s*$", text, re.M)       # "BSSID" lines don't match
    return safe_text(m.group(1), 64) if m and connected else None


def refresh_routes() -> None:
    """scapy reads the routing table once; re-read it to notice a Wi-Fi change."""
    try:
        from scapy.all import conf
        conf.route.resync()
    except Exception:
        pass


def local_network() -> Dict:
    """Find this laptop's active network: interface, IP, MAC, router and subnet."""
    from scapy.all import conf, get_if_hwaddr

    iface, my_ip, gateway = conf.route.route("8.8.8.8")     # the route the internet traffic takes
    if not my_ip or my_ip == "0.0.0.0":
        raise RuntimeError("No active network connection found.")
    cidr = None
    best_prefix = -1
    me = ipaddress.ip_address(my_ip)
    for route in conf.route.routes:
        net_int, mask_int = route[0], route[1]
        try:
            prefix = bin(mask_int).count("1")
            net = ipaddress.ip_network(f"{ipaddress.ip_address(net_int)}/{prefix}", strict=False)
        except ValueError:
            continue
        if 8 <= prefix <= 30 and me in net and prefix > best_prefix:
            cidr, best_prefix = str(net), prefix
    cidr = cidr or str(ipaddress.ip_network(f"{my_ip}/24", strict=False))
    try:
        my_mac = normalize_mac(get_if_hwaddr(iface))
    except Exception:
        my_mac = None
    try:                                   # friendly adapter name ("Wi-Fi", "Intel Wi-Fi 6...")
        from scapy.interfaces import resolve_iface
        obj = resolve_iface(iface)
        name = " - ".join(x for x in (getattr(obj, "name", None), getattr(obj, "description", None)) if x)
    except Exception:
        name = None
    name = name or getattr(iface, "description", None) or getattr(iface, "name", None) or str(iface)
    return {"iface": iface, "iface_name": safe_text(name, 60), "ip": my_ip, "mac": my_mac,
            "gateway": gateway if gateway and gateway != "0.0.0.0" else None, "cidr": cidr}
