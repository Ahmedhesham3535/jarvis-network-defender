"""Detection rules.

Each rule takes a list of PacketEvents and returns a list of "findings" (plain
dicts). alerts.py then turns findings into full alerts.

Rules are pure Python on purpose: no scapy, no network, no files. That makes
them easy to test with fake events (see tests/test_detections.py).
"""

from collections import Counter, defaultdict, deque
from typing import Dict, List, Tuple

from .models import PacketEvent

# Default settings for the port-scan rule. Tune these like you'd tune a Splunk alert:
# lower threshold = catches slower/smaller scans, but more false positives.
PORT_SCAN_WINDOW_SECONDS = 60
PORT_SCAN_THRESHOLD = 20


def detect_port_scans(
    events: List[PacketEvent],
    window_seconds: float = PORT_SCAN_WINDOW_SECONDS,
    threshold: int = PORT_SCAN_THRESHOLD,
) -> List[Dict]:
    """Port scan (MITRE ATT&CK T1046 - Network Service Discovery).

    Logic, in Splunk terms:
        TCP SYN packets | stats dc(dest_port) by src, dest within 60s | where count >= 20

    For every (source, target) pair we slide a 60-second window over its SYN
    packets and count how many DIFFERENT destination ports it tried. A normal
    client talks to a few ports (443, 80...). A scanner tries dozens or thousands.
    """
    # 1. Collect connection attempts (SYN without ACK) per (source, target) pair.
    attempts: Dict[Tuple[str, str], List[Tuple[float, int]]] = defaultdict(list)
    for e in events:
        if e.is_syn and e.dport is not None and e.src and e.dst:
            attempts[(e.src, e.dst)].append((e.ts, e.dport))

    findings = []
    for (src, dst), hits in attempts.items():
        hits.sort()                      # oldest first
        window = deque()                 # the (ts, port) hits inside the current 60 s
        ports_in_window = Counter()      # how many times each port appears in the window
        best = None                      # the worst (most ports) window we have seen

        for ts, port in hits:
            # Add the new hit to the window...
            window.append((ts, port))
            ports_in_window[port] += 1

            # ...and drop hits that are now older than the window.
            while window and ts - window[0][0] > window_seconds:
                _, old_port = window.popleft()
                ports_in_window[old_port] -= 1
                if ports_in_window[old_port] == 0:
                    del ports_in_window[old_port]

            distinct = len(ports_in_window)
            if distinct >= threshold and (best is None or distinct > best["distinct_ports"]):
                best = {
                    "distinct_ports": distinct,
                    "start": window[0][0],
                    "end": ts,
                    "sample_ports": sorted(ports_in_window)[:15],
                    "syn_packets": len(window),
                }

        if best:
            findings.append({
                "rule": "Port scan",
                "mitre_technique": "T1046",
                "mitre_name": "Network Service Discovery",
                "src_ip": src,
                "dest_ip": dst,
                **best,
            })

    # Worst first: the pair with the most ports scanned.
    findings.sort(key=lambda f: f["distinct_ports"], reverse=True)
    return findings


# ------------------------------------------------------------------------------------------
# Brute force / password guessing (MITRE ATT&CK T1110)
# ------------------------------------------------------------------------------------------
#
# Jarvis can't see passwords (SSH, RDP... are encrypted), but it can see the SHAPE of the
# attack: one machine opening connection after connection to the SAME login port.
# (A port scan is the opposite: many different ports, a few tries each.)
#
# Two speeds, three levels:
#   LOW    -  5+ attempts in 10 minutes  -> a human guessing passwords   (T1110.001)
#   MEDIUM - 10+ attempts in 60 seconds  -> an automated tool like Hydra  (T1110)
#   HIGH   - 50+ attempts in 10 minutes  -> full-speed brute force        (T1110)
# A slow guesser who speeds up gets an UPGRADED alert (escalation), not silence.
#
# Thresholds fit a home laptop that isn't a server: nobody should be logging in to it over
# the network at all, so even 5 attempts from another device is suspicious.
# Note: Jarvis counts CONNECTIONS, not passwords. One SSH connection can try up to ~6
# passwords; RDP is usually one per connection. The host log (Windows 4625) sees each guess.

AUTH_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 110: "POP3", 143: "IMAP", 445: "SMB",
              1433: "MS SQL", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC"}
# Web ports (80/443) are left out on purpose: loading one web page opens dozens of
# connections, so normal browsing would look like an attack.

BRUTE_SLOW_WINDOW = 600      # 10 minutes - human speed
BRUTE_FAST_WINDOW = 60       # 1 minute   - tool speed
BRUTE_THRESHOLDS = {"low": 5, "medium": 10, "high": 50}
# Windows opens many SMB (445) connections on its own (shared folders, printers), so SMB
# needs more evidence before Jarvis calls it an attack.
SMB_THRESHOLDS = {"low": 15, "medium": 30, "high": 100}
BRUTE_COOLDOWN = 300         # same level for the same attack: at most once per 5 minutes
_RANK = {"low": 1, "medium": 2, "high": 3}


class BruteForceDetector:
    """Streaming detector: feed it events one by one (live traffic or a capture file)."""

    def __init__(self):
        self._slow: Dict[Tuple[str, str, int], deque] = defaultdict(deque)   # attempt times, last 10 min
        self._fast: Dict[Tuple[str, str, int], deque] = defaultdict(deque)   # attempt times, last 60 s
        self._alerted: Dict[Tuple[str, str, int], Tuple[int, float]] = {}    # key -> (level rank, time)
        self._first: Dict[Tuple[str, str, int], float] = {}                  # when this attack started
        self._events = 0

    def feed(self, e: PacketEvent):
        """Returns a finding (dict) when an alert should be raised, otherwise None."""
        # 1. Only new connection attempts (SYN without ACK) to a login service count.
        if not (e.is_syn and e.dport in AUTH_PORTS and e.src and e.dst):
            return None
        self._events += 1
        if self._events % 2000 == 0:
            self._prune(e.ts)

        # 2. Remember this attempt in both windows: (attacker, target, login port).
        key = (e.src, e.dst, e.dport)
        slow, fast = self._slow[key], self._fast[key]
        slow.append(e.ts)
        fast.append(e.ts)
        self._first.setdefault(key, e.ts)

        # 3. Forget attempts that slid out of each window.
        while slow and e.ts - slow[0] > BRUTE_SLOW_WINDOW:
            slow.popleft()
        while fast and e.ts - fast[0] > BRUTE_FAST_WINDOW:
            fast.popleft()
        if len(slow) == 1:
            self._first[key] = e.ts          # a new attack after a long quiet gap:
            self._alerted.pop(key, None)     # judge it on its own, not against the old one

        # 4. Which level has this attack reached?
        limits = SMB_THRESHOLDS if e.dport == 445 else BRUTE_THRESHOLDS
        if len(slow) >= limits["high"]:
            level = "high"
        elif len(fast) >= limits["medium"]:
            level = "medium"
        elif len(slow) >= limits["low"]:
            level = "low"
        else:
            return None

        # 5. Alert only if this is a NEW or HIGHER level - or the same level again after the
        #    cooldown. Never re-alert LOWER than before: once an attacker was rated MEDIUM,
        #    "password guessing (LOW)" for the same attack would only confuse the analyst.
        previous = self._alerted.get(key)
        escalated = previous is not None and _RANK[level] > previous[0]
        if previous is not None and not escalated:
            if _RANK[level] < previous[0] or e.ts - previous[1] < BRUTE_COOLDOWN:
                return None
        self._alerted[key] = (_RANK[level], e.ts)

        human = level == "low"
        return {
            "kind": "brute_force",
            "rule": "Password guessing" if human else "Brute force",
            "mitre_technique": "T1110.001" if human else "T1110",
            "mitre_name": "Brute Force: Password Guessing" if human else "Brute Force",
            "severity": level,
            "escalated": escalated,
            "src_ip": e.src,
            "dest_ip": e.dst,
            "dest_port": e.dport,
            "service": AUTH_PORTS[e.dport],
            "attempts_60s": len(fast),
            "attempts_10min": len(slow),
            "start": self._first[key],
            "end": e.ts,
        }

    def _prune(self, now: float) -> None:
        """Forget attacks that have been quiet for 10 minutes (keeps memory small)."""
        for key in [k for k, q in self._slow.items() if not q or now - q[-1] > BRUTE_SLOW_WINDOW]:
            for store in (self._slow, self._fast, self._first, self._alerted):
                store.pop(key, None)


def detect_brute_force(events: List[PacketEvent]) -> List[Dict]:
    """Capture-file version: replay the events in time order and keep the most serious
    finding for each (attacker, target, port)."""
    detector = BruteForceDetector()
    worst: Dict[Tuple[str, str, int], Dict] = {}
    for e in sorted(events, key=lambda ev: ev.ts):
        finding = detector.feed(e)
        if finding:
            key = (finding["src_ip"], finding["dest_ip"], finding["dest_port"])
            old = worst.get(key)
            if old is None or _RANK[finding["severity"]] >= _RANK[old["severity"]]:
                worst[key] = finding
    for key, finding in worst.items():           # report the full size and length of the attack
        attempts = detector._slow.get(key)
        if attempts:
            finding["attempts_10min"] = max(finding["attempts_10min"], len(attempts))
            finding["end"] = max(finding["end"], attempts[-1])
    return sorted(worst.values(), key=lambda f: (_RANK[f["severity"]], f["attempts_10min"]), reverse=True)


# Every rule Jarvis runs on capture files. New rules get added here.
RULES = [detect_port_scans, detect_brute_force]


def run_all_rules(events: List[PacketEvent]) -> List[Dict]:
    findings = []
    for rule in RULES:
        findings.extend(rule(events))
    return findings
