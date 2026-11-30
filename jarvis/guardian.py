"""Guardian mode - Jarvis watches the network live and speaks up when something happens.

Two parts:
  LiveDetector  - pure Python detection logic. It gets one event at a time and returns
                  alerts. No scapy, no network: easy to test with fake events.
  Guardian      - the sensor. It captures live packets with scapy (through Npcap on
                  Windows), turns them into events, and feeds the detector.

What a laptop on Wi-Fi can see (honest scope):
  - all traffic to and from THIS laptop (so: scans and attacks aimed at it),
  - broadcast traffic from everyone (ARP, DHCP) - enough to spot new devices joining
    and ARP spoofing (a classic man-in-the-middle attack on the local network).
  It can NOT see traffic between two other devices (e.g. your phone and your TV);
  that would need a network tap or a router/switch mirror port.

Privacy: packets are never saved. Only alerts (to output/alerts.jsonl) and the device
inventory (output/devices.json) are written.

Live rules (MITRE ATT&CK):
  - Port scan                          T1046      Network Service Discovery
  - ARP spoofing / poisoning           T1557.002  Adversary-in-the-Middle: ARP Cache Poisoning
  - New device on the network          T1200      Hardware Additions (unknown device joined)
  - Brute force / password guessing    T1110      Brute Force (T1110.001 Password Guessing)
  - Network sweep (host discovery)     T1018      Remote System Discovery (one device asking
                                                   "who has IP x?" for many addresses - e.g. nmap -sn, Fing)
  - Known Wi-Fi name, unknown router   T1557.004  Evil Twin (a trusted network's name answered by
                                                   a router Jarvis has never seen for it)

Per-network profiles (v0.10): the device list is kept per network, identified by the router's
MAC. On a network Jarvis doesn't know, it learns the devices for 10 minutes without "new device"
alerts; every attack rule stays on. Moving to another Wi-Fi while Guardian runs is noticed
within ~30 seconds and the profile is switched.
"""

import threading
import time
from collections import Counter, defaultdict, deque
from typing import Callable, Dict, List, Optional

from .alerts import SEVERITY_RANK, _severity, build_alert, make_alert
from .detections import PORT_SCAN_THRESHOLD, PORT_SCAN_WINDOW_SECONDS, BruteForceDetector
from .inventory import Inventory, arp_sweep, describe_device
from .models import PacketEvent
from .netinfo import local_network, normalize_mac, refresh_routes, safe_text, scan_range, wifi_ssid

ALERT_COOLDOWN = 300          # don't repeat the same alert for 5 minutes
NEW_ATTACK_AFTER = 600        # 10 quiet minutes after the last alert = the next scan is a NEW attack
IP_REASSIGN_AFTER = 600       # an old IP->MAC pairing unseen for 10 min is a normal DHCP reuse
HOST_SWEEP_WINDOW = 60        # host discovery: distinct IPs asked for by one device ...
HOST_SWEEP_THRESHOLD = 30     # ... within 60 s (a normal device asks for a handful)
SWEEP_EVERY = 600             # active device check every 10 minutes while Guardian runs
NET_CHECK_EVERY = 30          # did the laptop move to another Wi-Fi? (cheap: routing table + SSID)
BPF_FILTER = ("arp or (udp and (port 67 or port 68)) or "
              "(tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn)")   # only what the rules need


class LiveDetector:
    def __init__(self, inventory: Inventory, me: Dict, window: float = PORT_SCAN_WINDOW_SECONDS,
                 threshold: int = PORT_SCAN_THRESHOLD):
        self.inventory = inventory
        self.me = me
        self.window = window
        self.threshold = threshold
        self._syn: Dict[tuple, deque] = defaultdict(deque)
        self._ports: Dict[tuple, Counter] = defaultdict(Counter)
        self._arp: Dict[str, Dict] = {}                # ip -> {"mac", "ts"}
        self._trusted_gateway_mac: Optional[str] = None
        self.brute = BruteForceDetector()
        self._last_alert: Dict[tuple, float] = {}
        self._scan_alerted: Dict[tuple, tuple] = {}             # (src, dst) -> (severity rank, time)
        self._who_has: Dict[str, deque] = defaultdict(deque)      # asker MAC -> (ts, target ip)
        self._who_has_targets: Dict[str, Counter] = defaultdict(Counter)
        self._events = 0

    # ------------------------------------------------------------------ helpers

    def _cooldown_ok(self, key: tuple, ts: float) -> bool:
        last = self._last_alert.get(key)
        if last is not None and ts - last < ALERT_COOLDOWN:
            return False
        self._last_alert[key] = ts
        return True

    def trust_gateway(self, mac: Optional[str]) -> None:
        """The router's real MAC, learned from an active scan before any attacker could lie to us."""
        if mac:
            self._trusted_gateway_mac = normalize_mac(mac)

    # ------------------------------------------------------------------ port scan (T1046)

    def feed_event(self, ev: PacketEvent) -> List[Dict]:
        if not (ev.is_syn and ev.dport is not None and ev.src and ev.dst):
            return []
        alerts = self._brute_force(ev)
        self._events += 1
        if self._events % 2000 == 0:
            self._prune(ev.ts)
        key = (ev.src, ev.dst)
        window, ports = self._syn[key], self._ports[key]
        window.append((ev.ts, ev.dport))
        ports[ev.dport] += 1
        while window and ev.ts - window[0][0] > self.window:
            _, old = window.popleft()
            ports[old] -= 1
            if ports[old] == 0:
                del ports[old]
        if len(ports) < self.threshold:
            return alerts

        # Escalation: LOW (20+ ports) -> MEDIUM (100+) -> HIGH (500+). A growing scan gets a new,
        # upgraded alert instead of being muted by the cooldown; never re-alerted LOWER.
        level = _severity({"distinct_ports": len(ports)})
        rank = SEVERITY_RANK[level]
        previous = self._scan_alerted.get(key)
        if previous is not None and ev.ts - previous[1] > NEW_ATTACK_AFTER:
            previous = None                    # long gap: a new scan, judged on its own
        escalated = previous is not None and rank > previous[0]
        if previous is not None and not escalated:
            if rank < previous[0] or ev.ts - previous[1] < ALERT_COOLDOWN:
                return alerts
        self._scan_alerted[key] = (rank, ev.ts)
        finding = {"rule": "Port scan", "mitre_technique": "T1046", "mitre_name": "Network Service Discovery",
                   "src_ip": ev.src, "dest_ip": ev.dst, "distinct_ports": len(ports), "start": window[0][0],
                   "end": ev.ts, "sample_ports": sorted(ports)[:15], "syn_packets": len(window)}
        alert = build_alert(finding, "live")
        alert["detected_by"] = "Jarvis Guardian"
        alert["escalated"] = escalated
        if escalated:
            alert["description"] += (f" Escalated to {level.upper()}: the scan keeps growing "
                                     f"({len(ports)} ports in the last minute).")
        if ev.src == self.me.get("ip"):
            alert["description"] += " The scan comes from THIS laptop (for example your own nmap test)."
        return alerts + [alert]

    def _brute_force(self, ev: PacketEvent) -> List[Dict]:
        """Brute force / password guessing (T1110) - logic lives in detections.BruteForceDetector,
        shared with capture-file analysis."""
        finding = self.brute.feed(ev)
        if not finding:
            return []
        alert = build_alert(finding, "live")
        alert["detected_by"] = "Jarvis Guardian"
        if ev.src == self.me.get("ip"):
            alert["description"] += " The attempts come from THIS laptop (for example your own Hydra test)."
        return [alert]

    def _prune(self, now: float) -> None:
        for key in [k for k, w in self._syn.items() if not w or now - w[-1][0] > self.window]:
            self._syn.pop(key, None)
            self._ports.pop(key, None)
            last = self._scan_alerted.get(key)
            if last and now - last[1] > ALERT_COOLDOWN:
                self._scan_alerted.pop(key, None)       # an old, finished scan

    # ------------------------------------------------------------------ ARP: spoofing + new devices

    def feed_arp(self, ts: float, ip: str, mac: str, op: Optional[int] = None,
                 target: Optional[str] = None) -> List[Dict]:
        """Every ARP packet says 'IP x is at MAC y'. Watch for those claims changing.
        ARP requests (op 1, "who has <target>?") also reveal host-discovery sweeps."""
        mac = normalize_mac(mac)
        alerts = []
        if op == 1 and target and mac and mac != "00:00:00:00:00:00":
            alerts += self._host_sweep(ts, ip, mac, target)
        if not ip or ip == "0.0.0.0" or not mac or mac == "00:00:00:00:00:00":
            return alerts
        gateway = self.me.get("gateway")

        if ip == gateway and self._trusted_gateway_mac is None:
            self._trusted_gateway_mac = mac

        previous = self._arp.get(ip)
        if ip == gateway and mac != self._trusted_gateway_mac:
            if self._cooldown_ok(("arp", ip, mac), ts):
                alerts.append(self._spoof_alert(ts, ip, mac, self._trusted_gateway_mac, gateway=True))
        elif previous and previous["mac"] != mac and ts - previous["ts"] < IP_REASSIGN_AFTER:
            if self._cooldown_ok(("arp", ip, mac), ts):
                alerts.append(self._spoof_alert(ts, ip, mac, previous["mac"], gateway=False))
        if ip != gateway or mac == self._trusted_gateway_mac:
            self._arp[ip] = {"mac": mac, "ts": ts}

        alerts += self.feed_device(ts, mac, ip, source="arp")
        return alerts

    def _host_sweep(self, ts: float, ip: str, mac: str, target: str) -> List[Dict]:
        """One device asking for many different IPs in a short time = a network sweep (T1018)."""
        if mac == self.me.get("mac") or ip == self.me.get("gateway"):
            return []          # Jarvis's own device checks, and the router's normal ARP upkeep
        window, targets = self._who_has[mac], self._who_has_targets[mac]
        window.append((ts, target))
        targets[target] += 1
        while window and ts - window[0][0] > HOST_SWEEP_WINDOW:
            _, old = window.popleft()
            targets[old] -= 1
            if targets[old] == 0:
                del targets[old]
        if len(targets) < HOST_SWEEP_THRESHOLD or not self._cooldown_ok(("sweep", mac), ts):
            return []
        who = describe_device(self.inventory.devices.get(mac, {"mac": mac}), self.me)
        duration = ts - window[0][0]
        severity = "medium" if len(targets) >= 100 else "low"
        return [make_alert(
            "Network sweep (host discovery)", severity, "T1018", "Remote System Discovery", ip or "-", None,
            f"{ip or mac} - {who} - asked for {len(targets)} different IP addresses "
            f"{'in under a second' if duration < 1 else f'in {duration:.0f} seconds'}. "
            "It is mapping which devices are alive on your network - usually the first step before "
            "port-scanning the ones it finds.",
            "If it's your own tool (Fing, nmap -sn, an inventory app) this is expected. If you don't know why "
            "this device is sweeping, identify it in your router's client list and watch for a port scan next.",
            ts, src_mac=mac, distinct_targets=len(targets))]

    def _spoof_alert(self, ts, ip, new_mac, old_mac, gateway: bool) -> Dict:
        who = describe_device(self.inventory.devices.get(new_mac, {"mac": new_mac}), self.me)
        if gateway:
            desc = (f"A device ({new_mac}, {who}) is claiming to be your router {ip}, whose real MAC is {old_mac}. "
                    "This is the signature of ARP spoofing: an attacker pretends to be the router so your "
                    "traffic flows through them (man-in-the-middle).")
            rec = ("Treat as serious. Find the device with that MAC in your router's client list and disconnect it. "
                   "Avoid logging in to anything until it's resolved. If it's your own lab test (e.g. arpspoof "
                   "or Bettercap from Kali), this proves the detection works.")
            severity = "high"
        else:
            desc = (f"IP {ip} changed from MAC {old_mac} to {new_mac} ({who}) within minutes. Either two devices "
                    "are fighting over one address (IP conflict) or someone is spoofing ARP replies.")
            rec = ("Check both MAC addresses in your router's client list. A one-off change after a device "
                   "reconnects is usually harmless; repeated flips are not.")
            severity = "medium"
        return make_alert("ARP spoofing" if gateway else "ARP change (possible spoofing)", severity, "T1557.002",
                          "Adversary-in-the-Middle: ARP Cache Poisoning", ip, self.me.get("ip"), desc, rec, ts,
                          src_mac=new_mac, previous_mac=old_mac)

    def feed_device(self, ts: float, mac: str, ip: Optional[str], hostname: Optional[str] = None,
                    source: str = "dhcp") -> List[Dict]:
        new = self.inventory.observe(mac, ip, ts, hostname=hostname, source=source)
        if not new:
            return []
        self.inventory.save()
        who = describe_device(new, self.me)
        extra = " It uses a private random MAC, which is typical for phones." if new.get("random_mac") else ""
        return [make_alert(
            "New device on the network", "low", "T1200", "Hardware Additions", ip, None,
            f"A device Jarvis has never seen joined your network: {who}, IP {ip or 'not assigned yet'}, "
            f"MAC {new['mac']}.{extra}",
            "If you recognise it (a guest's phone, a new gadget), give it a name in Jarvis. If you don't, check "
            "your router's client list, and change the Wi-Fi password if it shouldn't be there.",
            ts, src_mac=new["mac"])]


class Guardian:
    """Live sensor: captures packets and runs the LiveDetector. Start/stop from any thread."""

    def __init__(self, inventory: Inventory, on_alert: Callable[[Dict], None],
                 log: Callable[[str], None] = lambda _m: None,
                 on_network: Callable[[Dict], None] = lambda _r: None):
        self.inventory = inventory
        self.on_network = on_network
        self.on_alert = on_alert
        self.log = log
        self.net: Optional[Dict] = None
        self.detector: Optional[LiveDetector] = None
        self.packets = 0
        self.alerts = 0
        self.started = None
        self._sniffer = None
        self._stop = threading.Event()
        self._warned_iface = False

    @property
    def running(self) -> bool:
        return self._sniffer is not None

    def start(self) -> Dict:
        """Start watching. Raises RuntimeError with a clear message if capture isn't possible."""
        from scapy.all import AsyncSniffer

        self.net = local_network()
        self.net["ssid"] = wifi_ssid()
        self.detector = LiveDetector(self.inventory, self.net)
        self.packets = self.alerts = 0
        self._stop.clear()

        # Learn the router's real MAC first with an active check, before trusting what we overhear.
        self._sweep(initial=True)

        last_error = None
        for bpf in (BPF_FILTER, None):          # some drivers can't compile filters: fall back to none
            sniffer = AsyncSniffer(iface=self.net["iface"], prn=self._handle, store=False, filter=bpf)
            try:
                sniffer.start()
                time.sleep(0.8)
                if sniffer.exception is not None:
                    raise sniffer.exception
                if sniffer.thread is not None and not sniffer.thread.is_alive():
                    raise RuntimeError("the capture stopped immediately")
                self._sniffer = sniffer
                break
            except Exception as exc:   # noqa: BLE001 - shown to the user
                last_error = exc
                try:
                    sniffer.stop(join=False)
                except Exception:
                    pass
        if self._sniffer is None:
            raise RuntimeError(_capture_help(last_error))

        self.started = time.time()
        threading.Thread(target=self._sweeper, daemon=True).start()
        return self.net

    def stop(self) -> None:
        self._stop.set()
        sniffer, self._sniffer = self._sniffer, None
        if sniffer is not None:
            try:
                sniffer.stop(join=True)
            except Exception:
                pass

    def stats(self) -> Dict:
        return {"packets": self.packets, "alerts": self.alerts,
                "running_seconds": int(time.time() - self.started) if self.started else 0,
                "devices_online": len(self.inventory.online())}

    # ------------------------------------------------------------------ internals

    def _emit(self, alerts: List[Dict]) -> None:
        for alert in alerts:
            self.alerts += 1
            self.on_alert(alert)

    def _handle(self, pkt) -> None:
        """Called by scapy for every captured packet (on the capture thread)."""
        self.packets += 1
        try:
            from scapy.all import ARP
            from scapy.layers.dhcp import BOOTP, DHCP
            from .reader import to_event
            if ARP in pkt:
                arp = pkt[ARP]
                self._emit(self.detector.feed_arp(float(pkt.time), arp.psrc, arp.hwsrc,
                                                  op=int(arp.op), target=arp.pdst))
            elif DHCP in pkt and BOOTP in pkt:
                self._emit(self._dhcp(pkt))
            else:
                self._emit(self.detector.feed_event(to_event(pkt)))
        except Exception as exc:   # one strange packet must never kill the sensor
            self.log(f"Guardian skipped a packet: {exc}")

    def _dhcp(self, pkt) -> List[Dict]:
        from scapy.layers.dhcp import BOOTP, DHCP
        mac = ":".join(f"{b:02x}" for b in bytes(pkt[BOOTP].chaddr)[:6])
        hostname = None
        for opt in pkt[DHCP].options:
            if isinstance(opt, tuple) and opt[0] == "hostname":
                raw = opt[1]
                hostname = safe_text(raw.decode("utf-8", "ignore") if isinstance(raw, bytes) else raw)
        ip = pkt[BOOTP].yiaddr if pkt[BOOTP].yiaddr not in ("0.0.0.0", None) else None
        return self.detector.feed_device(float(pkt.time), mac, ip, hostname=hostname, source="dhcp")

    def _sweep(self, initial: bool = False) -> None:
        try:
            target = scan_range(self.net["cidr"], self.net["ip"])
            found = arp_sweep(str(target), self.net["iface"])
        except Exception as exc:
            self.log(f"Device check skipped: {exc}")
            return
        now = time.time()
        if initial:
            # Which network is this? The router's MAC (from the active ARP check) is its identity.
            router = next((d["mac"] for d in found if d["ip"] == self.net.get("gateway")), None)
            result = self.inventory.enter_network(router, self.net.get("ssid"), self.net.get("gateway"),
                                                  self.net.get("cidr"), now)
            if router:
                self.detector.trust_gateway(router)
            if result["status"] == "lookalike":
                self._emit([self._evil_twin_alert(now, router, result["profile"])])
            self.on_network(result)
        first = not self.inventory.baseline
        for d in found:
            self._emit(self.detector.feed_device(now, d["mac"], d["ip"], source="scan"))
        if self.net.get("mac"):
            self.inventory.observe(self.net["mac"], self.net["ip"], now, source="self")
        if first:
            self.inventory.baseline = True
        self.inventory.save()

    def _evil_twin_alert(self, ts: float, router: Optional[str], profile: Dict) -> Dict:
        ssid = profile.get("ssid") or "a trusted network"
        return make_alert(
            "Known Wi-Fi name, unknown router", "medium", "T1557.004", "Evil Twin",
            self.net.get("gateway"), self.net.get("ip"),
            f"You are connected to \"{ssid}\", the name of a network you trust, but the router answering "
            f"({router or 'unknown MAC'}) is not the one Jarvis knows for it. An attacker can create a fake access "
            "point with the same name (an \"evil twin\") to sit between you and the internet.",
            "If you just replaced your router or added a mesh/extender, mark this network as trusted. If not: "
            "disconnect, forget the network on this laptop, reconnect only next to your real router, and "
            "avoid logging in to anything until you have.",
            ts, router_mac=router, ssid=profile.get("ssid"))

    def _network_changed(self) -> bool:
        """Notice moving to another Wi-Fi while Guardian is running, and switch profiles."""
        try:
            refresh_routes()
            now = local_network()
            now["ssid"] = wifi_ssid()
        except Exception:
            return False
        same = all(now.get(k) == self.net.get(k) for k in ("ip", "gateway", "cidr", "ssid"))
        if same:
            return False
        if str(now.get("iface")) != str(self.net.get("iface")):
            if not self._warned_iface:
                self._warned_iface = True
                self.log("The network adapter changed (e.g. Wi-Fi to cable). Restart Guardian to watch the new one.")
            return False
        where = now.get("ssid") or now.get("cidr")
        self.log(f"Network changed: now on {where} ({now.get('ip')}). Switching Guardian to it.")
        self.net = now
        self.detector = LiveDetector(self.inventory, self.net)
        self._sweep(initial=True)
        return True

    def _sweeper(self) -> None:
        last_sweep = time.time()
        while not self._stop.wait(NET_CHECK_EVERY):
            if self._network_changed():
                last_sweep = time.time()
            elif time.time() - last_sweep >= SWEEP_EVERY:
                self._sweep()
                last_sweep = time.time()


def _capture_help(exc: Optional[Exception]) -> str:
    text = str(exc or "unknown error")
    low = text.lower()
    if "winpcap" in low or "npcap" in low or "libpcap" in low or "layer 2" in low:
        return ("Live capture needs Npcap. Wireshark usually installs it; otherwise get it from npcap.com "
                f"(keep 'WinPcap API-compatible mode' ticked). Details: {text}")
    if "permission" in low or "access" in low or "denied" in low:
        return ("Windows refused access to the network adapter. Npcap may be set to 'admin only' - "
                f"run Jarvis as administrator or reinstall Npcap without that option. Details: {text}")
    return f"Could not start live capture: {text}"
