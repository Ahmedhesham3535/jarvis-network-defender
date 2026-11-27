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


# Every rule Jarvis runs. New rules (brute force, cleartext creds...) get added here.
RULES = [detect_port_scans]


def run_all_rules(events: List[PacketEvent]) -> List[Dict]:
    findings = []
    for rule in RULES:
        findings.extend(rule(events))
    return findings
