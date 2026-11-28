"""The whole pipeline in one place: read -> summarize -> detect -> observe -> report.

Both the command line (main.py) and the interface (app.py) call analyze_capture(),
so they always behave the same way.
"""

from collections import Counter, defaultdict
from typing import Callable, Dict, Iterable, List, Optional

from .alerts import SEVERITY_RANK, build_alert, save_alerts
from .detections import run_all_rules
from .domains import is_safe_over_http, lookup
from .models import PacketEvent
from .services import CLEARTEXT_PORTS, is_local, service_name, service_port


# ---------------------------------------------------------------------------- summary

def summarize(events: List[PacketEvent]) -> Dict:
    """Traffic statistics - the 'what does this capture look like' view."""
    if not events:
        return {"packets": 0, "bytes": 0, "duration_seconds": 0, "unique_ips": 0,
                "local_ips": 0, "external_ips": 0, "top_talkers": [], "protocols": {},
                "services": [], "conversations": [], "dns_domains": [], "https_sites": [],
                "http_requests": [], "unknown_domains": [], "likely_this_device": None}

    talkers = Counter(e.src for e in events if e.src)
    ips = {e.src for e in events if e.src} | {e.dst for e in events if e.dst}
    times = [e.ts for e in events]

    # Which services were used? (HTTPS, DNS, ...)
    services = Counter()
    for e in events:
        if e.proto in ("TCP", "UDP"):
            services[service_name(e.proto, service_port(e.proto, e.sport, e.dport))] += 1

    # Conversations: who talked to whom (direction-independent), with packets and bytes.
    conv = defaultdict(lambda: {"packets": 0, "bytes": 0, "service": ""})
    for e in events:
        if not (e.src and e.dst):
            continue
        a, b = sorted([e.src, e.dst])
        key = (a, b, e.proto)
        conv[key]["packets"] += 1
        conv[key]["bytes"] += e.length
        if e.proto in ("TCP", "UDP") and not conv[key]["service"]:
            conv[key]["service"] = service_name(e.proto, service_port(e.proto, e.sport, e.dport))
    conversations = sorted(
        ({"a": k[0], "b": k[1], "proto": k[2], **v} for k, v in conv.items()),
        key=lambda c: c["bytes"], reverse=True,
    )[:12]

    # "This device" = the local machine acting like a user's computer: it looks up
    # domains and opens websites. Fall back to the busiest local IPv4 address.
    clients = Counter(e.src for e in events
                      if e.src and is_local(e.src) and (e.dns_query or e.tls_sni or e.http_host))
    # Prefer IPv4 (e.g. 192.168.1.7) over IPv6 link-local (fe80::...) - same machine, easier to read.
    ranked = [ip for ip, _ in clients.most_common()]
    local_talkers = [ip for ip in ranked if ":" not in ip] or ranked or \
                    [ip for ip, _ in talkers.most_common() if is_local(ip) and ":" not in ip]
    return {
        "packets": len(events),
        "bytes": sum(e.length for e in events),
        "duration_seconds": round(max(times) - min(times), 2),
        "unique_ips": len(ips),
        "local_ips": sum(1 for ip in ips if is_local(ip)),
        "external_ips": sum(1 for ip in ips if not is_local(ip)),
        "top_talkers": talkers.most_common(8),
        "likely_this_device": local_talkers[0] if local_talkers else None,
        "protocols": dict(Counter(e.proto for e in events).most_common()),
        "services": services.most_common(10),
        "conversations": conversations,
        "dns_domains": Counter(e.dns_query for e in events if e.dns_query).most_common(25),
        "https_sites": Counter(e.tls_sni for e in events if e.tls_sni).most_common(25),
        "http_requests": sorted({(e.http_host, e.http_request) for e in events if e.http_host})[:25],
        "unknown_domains": sorted({d for d in
                                   [e.dns_query for e in events if e.dns_query] +
                                   [e.tls_sni for e in events if e.tls_sni] +
                                   [e.http_host for e in events if e.http_host]
                                   if d != "unknown host" and lookup(d) is None})[:25],
    }


# ---------------------------------------------------------------------------- observations

def observe(events: List[PacketEvent], summary: Dict) -> List[Dict]:
    """Things worth knowing that are not attacks: hygiene and risk notes."""
    notes = []

    # Tuning: OCSP, connectivity checks and signed updates use HTTP *by design* - not a risk.
    risky = [(h, r) for h, r in summary["http_requests"] if not is_safe_over_http(h)]
    by_design = sorted({h for h, _ in summary["http_requests"] if is_safe_over_http(h)})
    if risky:
        hosts = sorted({h for h, _ in risky})
        notes.append({
            "level": "warning", "title": "Unencrypted web traffic (HTTP)",
            "detail": f"{len(risky)} HTTP request(s) to {', '.join(hosts[:5])}. "
                      "Anyone on the network path can read or change this traffic, including passwords "
                      "typed into those pages.",
            "advice": "Prefer HTTPS sites; never log in on an HTTP page.",
        })
    if by_design:
        notes.append({
            "level": "info", "title": "HTTP used by design (safe)",
            "detail": f"{', '.join(by_design[:5])} use plain HTTP on purpose (certificate checks, connectivity "
                      "checks or signed updates). Their content is protected by digital signatures.",
            "advice": "No action needed - this is normal Windows/browser behaviour.",
        })

    cleartext = Counter()
    for e in events:
        if e.proto == "TCP":
            port = service_port(e.proto, e.sport, e.dport)
            if ("TCP", port) in CLEARTEXT_PORTS and port != 80:
                cleartext[CLEARTEXT_PORTS[("TCP", port)]] += 1
    for proto, count in cleartext.items():
        notes.append({
            "level": "warning", "title": f"Cleartext protocol in use: {proto}",
            "detail": f"{count} packets used {proto}, which sends data (often credentials) without encryption.",
            "advice": f"Replace {proto} with its encrypted version (e.g. SFTP/SSH, IMAPS).",
        })

    remote_admin = [s for s, _ in summary["services"] if s.startswith(("RDP", "SSH", "VNC", "SMB"))]
    if remote_admin:
        notes.append({
            "level": "info", "title": "Remote access / file sharing seen",
            "detail": f"Traffic for {', '.join(remote_admin)}. Normal in a lab, but these are top targets "
                      "for brute force and lateral movement.",
            "advice": "Make sure these services are expected and never exposed to the internet.",
        })

    if summary["unknown_domains"]:
        notes.append({
            "level": "info", "title": f"{len(summary['unknown_domains'])} domain(s) not in Jarvis's notes",
            "detail": ", ".join(summary["unknown_domains"][:8]) + ". Unknown doesn't mean bad.",
            "advice": "If you don't recognise one, check it on a reputation site such as VirusTotal.",
        })
    if summary["external_ips"]:
        notes.append({
            "level": "info", "title": "Internet connections",
            "detail": f"{summary['external_ips']} external IP address(es) were contacted.",
            "advice": "Compare the domains below with what you were doing during the capture.",
        })
    return notes


def status_of(alerts: List[Dict], notes: List[Dict]) -> str:
    if any(a["severity"] == "high" for a in alerts):
        return "RED"
    if alerts or any(n["level"] == "warning" for n in notes):
        return "AMBER"
    return "GREEN"


# ---------------------------------------------------------------------------- speech

def narrate(summary: Dict, alerts: List[Dict]) -> str:
    """Short sentence for the activity log."""
    text = f"Analysis complete. {summary['packets']:,} packets analyzed. "
    if not alerts:
        return text + "No threats detected. The network looks clean."
    worst = alerts[0]
    return text + (f"Warning. {len(alerts)} alert{'s' if len(alerts) > 1 else ''}. "
                   f"Most serious: {worst['rule']} from {worst['src_ip']} against {worst['dest_ip']}.")


def _join(items: List[str]) -> str:
    items = list(items)
    if len(items) <= 1:
        return "".join(items)
    return ", ".join(items[:-1]) + " and " + items[-1]


def briefing(summary: Dict, alerts: List[Dict], notes: List[Dict], status: str) -> str:
    """The spoken security briefing - what an analyst would tell you in 30 seconds."""
    if summary["packets"] == 0:
        return "The capture is empty. There is nothing to analyze."
    status_words = {"GREEN": "green. All clear.", "AMBER": "amber. Some things need your attention.",
                    "RED": "red. Action required."}
    parts = [f"Here is your security briefing. Status {status_words[status]}",
             f"I analyzed {summary['packets']:,} packets over {summary['duration_seconds']:.0f} seconds, "
             f"involving {summary['unique_ips']} IP addresses, {summary['external_ips']} of them on the internet."]
    if summary["likely_this_device"]:
        parts.append(f"Your computer appears to be {summary['likely_this_device']}.")
    if summary["services"]:
        parts.append(f"Most traffic was {summary['services'][0][0]}.")
    sites = [d for d, _ in summary["https_sites"][:3]] or [d for d, _ in summary["dns_domains"][:3]]
    if sites:
        parts.append(f"Sites contacted include {_join(sites)}.")
    if alerts:
        worst = alerts[0]
        parts.append(f"{len(alerts)} threat alert{'s' if len(alerts) > 1 else ''}. "
                     f"The most serious is a {worst['rule'].lower()} from {worst['src_ip']} "
                     f"against {worst['dest_ip']}, severity {worst['severity']}. {worst['recommendation']}")
    else:
        parts.append("No attacks were detected.")
    warnings = [n for n in notes if n["level"] == "warning"]
    if warnings:
        parts.append(f"Note: {warnings[0]['title']}. {warnings[0]['advice']}")
    parts.append("The full report is open on your screen.")
    return " ".join(parts)


# ---------------------------------------------------------------------------- pipeline

def analyze_capture(
    path: str,
    output_dir: str = "output",
    log: Callable[[str], None] = print,
    reader: Optional[Callable[[str], Iterable[PacketEvent]]] = None,
    make_report: bool = True,
) -> Dict:
    """Run every step and return the results.

    `log` lets the caller decide where progress messages go (terminal or interface).
    `reader` can be swapped for a fake one in tests.
    """
    if reader is None:
        from .reader import read_capture
        reader = read_capture

    log(f"Loading capture: {path}")
    events = list(reader(path))
    log(f"Parsed {len(events):,} packets")

    summary = summarize(events)
    log("Running detection rules...")
    alerts = [build_alert(f, path) for f in run_all_rules(events)]
    alerts.sort(key=lambda a: SEVERITY_RANK.get(a["severity"], 0), reverse=True)   # most serious first
    notes = observe(events, summary)
    status = status_of(alerts, notes)

    alerts_file = None
    if alerts:
        alerts_file = save_alerts(alerts, output_dir)
        log(f"{len(alerts)} alert(s) saved to {alerts_file}")
    else:
        log("No threats detected")

    result = {
        "source_file": path,
        "summary": summary,
        "alerts": alerts,
        "observations": notes,
        "status": status,
        "alerts_file": alerts_file,
        "narration": narrate(summary, alerts),
        "briefing": briefing(summary, alerts, notes, status),
        "report_file": None,
    }
    if make_report:
        from .report import write_html_report
        result["report_file"] = write_html_report(result, output_dir)
        log(f"Report saved to {result['report_file']}")
    return result
