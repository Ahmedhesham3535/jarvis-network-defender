"""Turn findings into analyst-style alerts and save them.

Field names follow Splunk's Common Information Model (CIM) where possible
(src_ip, dest_ip, severity...). When Jarvis sends these alerts to Splunk later,
they will line up with firewall and endpoint data without any renaming.
"""

import json
import os
import uuid
from datetime import datetime, timezone
from typing import Dict, List


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


def _severity(finding: Dict) -> str:
    """Simple severity scale for port scans; other rules will get their own."""
    ports = finding.get("distinct_ports", 0)
    if ports >= 500:
        return "high"
    if ports >= 100:
        return "medium"
    return "low"


def build_alert(finding: Dict, source_file: str) -> Dict:
    """Write the alert the way a Tier 1 analyst would want to read it:
    what happened, the evidence, why it matters, and what to do next."""
    duration = max(finding["end"] - finding["start"], 0.0)
    sample = ", ".join(str(p) for p in finding["sample_ports"])

    return {
        "alert_id": str(uuid.uuid4()),
        "time": _iso(finding["start"]),
        "rule": finding["rule"],
        "severity": _severity(finding),
        "mitre_technique": finding["mitre_technique"],
        "mitre_name": finding["mitre_name"],
        "src_ip": finding["src_ip"],
        "dest_ip": finding["dest_ip"],
        "distinct_ports": finding["distinct_ports"],
        "syn_packets": finding["syn_packets"],
        "duration_seconds": round(duration, 2),
        "sample_ports": finding["sample_ports"],
        "description": (
            f"{finding['src_ip']} tried {finding['distinct_ports']} different ports on "
            f"{finding['dest_ip']} in {duration:.1f} seconds (ports: {sample}...). "
            "This pattern matches a port scan, usually the reconnaissance step before an attack."
        ),
        "recommendation": (
            "Check whether this host is authorised to scan (e.g. a vulnerability scanner). "
            "If not: identify the device, review what else it connected to, "
            "and consider isolating it."
        ),
        "source_file": os.path.basename(source_file),
        "detected_by": "Jarvis",
    }


def make_alert(rule: str, severity: str, technique: str, technique_name: str, src_ip, dest_ip,
               description: str, recommendation: str, ts: float, source: str = "live", **extra) -> Dict:
    """Generic alert for rules other than the port scan (same CIM-style fields)."""
    return {
        "alert_id": str(uuid.uuid4()),
        "time": _iso(ts),
        "rule": rule,
        "severity": severity,
        "mitre_technique": technique,
        "mitre_name": technique_name,
        "src_ip": src_ip or "-",
        "dest_ip": dest_ip or "-",
        "description": description,
        "recommendation": recommendation,
        "source_file": source,
        "detected_by": "Jarvis Guardian",
        **extra,
    }


def save_alerts(alerts: List[Dict], output_dir: str = "output") -> str:
    """Append alerts to output/alerts.jsonl (one JSON object per line).

    JSON Lines is easy to read back, and easy to send to Splunk's HTTP Event
    Collector later - one line = one event.
    """
    os.makedirs(output_dir, exist_ok=True)
    path = os.path.join(output_dir, "alerts.jsonl")
    with open(path, "a", encoding="utf-8") as f:
        for alert in alerts:
            f.write(json.dumps(alert) + "\n")
    return path
