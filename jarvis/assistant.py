"""Jarvis's conversation brain (rule-based for now).

You type a question, Jarvis matches it to one of a FIXED set of intents and answers
from the last analysis. This is the "allowlist" design from the plan: text is never
executed as a command, it can only select one of the actions listed below.
A local AI model (Ollama) can replace the matching later, but it will still only be
allowed to pick from this list.
"""

import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from .domains import describe

HELP = ("You can ask me: 'analyze' (choose a capture), 'report' or 'brief me', 'summary', 'what is <domain>', "
        "'top talkers', 'websites', 'dns', 'services', 'conversations', 'alerts', "
        "'explain alert 1', 'observations', 'demo', 'open report', 'voice on' or 'voice off'. "
        "Network: 'scan my network' (who's on my Wi-Fi), 'guardian on' / 'guardian off' (live watch).")

# (intent, keywords) - checked in order, first match wins.
INTENTS: List[Tuple[str, Tuple[str, ...]]] = [
    ("help", ("help", "what can you do", "commands")),
    ("whatis", ("what is ", "what's ", "who owns", "whats ")),
    ("voice_off", ("voice off", "mute")),
    ("voice_on", ("voice on", "unmute", "talk to me")),
    ("open_report", ("open report", "show report", "open the report")),
    ("briefing", ("report", "brief", "briefing", "how did it go", "what did you find")),
    ("explain", ("explain",)),
    ("alerts", ("alert", "threat", "attack", "danger", "port scan", "scanned")),
    ("observations", ("observation", "warning", "risk", "notes", "cleartext", "unencrypted")),
    ("websites", ("website", "sites", "https", "browsing", "visited")),
    ("dns", ("dns", "domain", "lookup")),
    ("services", ("service", "port", "protocol")),
    ("talkers", ("talker", "who is talking", "busiest", "top ip", "devices")),
    ("conversations", ("conversation", "who talked", "connections")),
    ("summary", ("summary", "status", "overview", "stats")),
    ("analyze", ("analyze", "analyse", "load", "open capture", "new capture", "capture")),
    ("demo", ("demo", "test capture")),
    ("greet", ("hello", "hi ", "hey", "good morning", "good evening", "jarvis")),
    ("thanks", ("thank", "thanks", "good job", "nice")),
]


@dataclass
class Reply:
    text: str                   # what Jarvis says (shown and spoken)
    action: Optional[str] = None  # what the interface should do, from a fixed list


# Network commands are checked FIRST, so "stop watching" isn't mistaken for "stop" and
# "devices on my wifi" isn't mistaken for a question about the last capture.
NETWORK_INTENTS: List[Tuple[str, Tuple[str, ...]]] = [
    ("guardian_off", ("guardian off", "stop guardian", "stop watching", "stop monitoring", "disable guardian",
                      "turn off guardian")),
    ("guardian_on", ("guardian on", "start guardian", "guardian mode", "watch my network", "guard my network",
                     "start monitoring", "monitor my network", "protect my network", "enable guardian",
                     "turn on guardian")),
    ("scan_network", ("scan my network", "scan the network", "scan network", "network scan", "who is on my",
                      "who's on my", "whos on my", "what devices", "which devices", "devices on my",
                      "connected to my wifi", "connected to my wi-fi", "connected to my network",
                      "find devices")),
]

STOP_WORDS = ("stop", "be quiet", "enough", "shut up", "quiet", "cancel", "silence")


def match_intent(message: str) -> Optional[str]:
    text = f" {message.lower().strip()} "
    for intent, keywords in NETWORK_INTENTS:
        if any(k in text for k in keywords):
            return intent
    # "stop" only counts as a command in a short message ("Jarvis, stop!"),
    # not inside a question like "how do I stop a port scan?"
    if len(text.split()) <= 3 and any(f" {w} " in text or f" {w}." in text for w in STOP_WORDS):
        return "stop"
    for intent, keywords in INTENTS:
        if any(k in text for k in keywords):
            return intent
    return None


def _top(items, n=5):
    return ", ".join(f"{k} ({v})" for k, v in items[:n])


def respond(message: str, result: Optional[Dict]) -> Reply:
    intent = match_intent(message)

    if intent == "help":
        return Reply(HELP)
    if intent == "scan_network":
        return Reply("Scanning your network now, one moment.", "scan_network")
    if intent == "guardian_on":
        return Reply("Activating Guardian mode. I'll watch the network and tell you if anything happens.",
                     "guardian_on")
    if intent == "guardian_off":
        return Reply("Guardian mode off.", "guardian_off")
    if intent == "whatis":
        found = re.search(r"([a-z0-9-]+(?:\.[a-z0-9-]+)+)", message.lower())
        if found:
            return Reply(describe(found.group(1).rstrip(".")))
        intent = match_intent(re.sub(r"what'?s|what is|who owns", "", message.lower())) or "help"
        if intent in ("help", "whatis"):
            return Reply(HELP)
    if intent == "stop":
        return Reply("", "stop")
    if intent == "voice_off":
        return Reply("Voice off. I'll keep answering in text.", "voice_off")
    if intent == "voice_on":
        return Reply("Voice on.", "voice_on")
    if intent == "analyze":
        return Reply("Choose a capture file and I'll analyze it.", "analyze")
    if intent == "demo":
        return Reply("Creating demo captures in the captures folder.", "demo")
    if intent == "greet":
        return Reply("At your service. Type 'help' to see what I can do.")
    if intent == "thanks":
        return Reply("Always happy to help.")
    if intent is None:
        return Reply("I didn't understand that. " + HELP)

    # Everything below needs an analysis first.
    if result is None:
        return Reply("I haven't analyzed anything yet. Say 'analyze' to choose a capture, or 'demo' for test files.")

    s = result["summary"]
    if intent == "open_report":
        return Reply("Opening the full report.", "open_report")
    if intent == "briefing":
        return Reply(result["briefing"], "open_report")
    if intent == "summary":
        return Reply(f"Status {result['status']}. {s['packets']:,} packets over {s['duration_seconds']} seconds, "
                     f"{s['unique_ips']} IP addresses ({s['external_ips']} on the internet), "
                     f"{len(result['alerts'])} alert(s).")
    if intent == "talkers":
        return Reply("Top talkers: " + _top(s["top_talkers"]) + "."
                     + (f" {s['likely_this_device']} is most likely your computer." if s["likely_this_device"] else ""))
    if intent == "websites":
        if s["https_sites"]:
            return Reply(f"HTTPS sites contacted: {_top(s['https_sites'], 8)}.")
        if s["dns_domains"]:
            return Reply(f"I couldn't read HTTPS site names, but DNS lookups show: {_top(s['dns_domains'], 8)}.")
        return Reply("No website names were visible in this capture.")
    if intent == "dns":
        return Reply(f"DNS lookups: {_top(s['dns_domains'], 8)}." if s["dns_domains"]
                     else "No DNS queries in this capture.")
    if intent == "services":
        return Reply(f"Services used: {_top(s['services'], 6)}.")
    if intent == "conversations":
        conv = s["conversations"][:5]
        if not conv:
            return Reply("No IP conversations in this capture.")
        return Reply("Biggest conversations: " + "; ".join(
            f"{c['a']} and {c['b']} over {c['service'] or c['proto']}, {c['bytes']:,} bytes" for c in conv) + ".")
    if intent == "observations":
        notes = result["observations"]
        if not notes:
            return Reply("Nothing notable beyond the alerts.")
        return Reply(" ".join(f"{n['title']}: {n['detail']}" for n in notes))
    if intent == "alerts":
        alerts = result["alerts"]
        if not alerts:
            return Reply("No threats detected in the last capture.")
        listing = "; ".join(f"{i}. {a['rule']} from {a['src_ip']} against {a['dest_ip']}, {a['severity']}"
                            for i, a in enumerate(alerts, 1))
        return Reply(f"{len(alerts)} alert(s): {listing}. Say 'explain alert 1' for details.")
    if intent == "explain":
        alerts = result["alerts"]
        if not alerts:
            return Reply("There are no alerts to explain. The last capture was clean.")
        found = re.search(r"\d+", message)
        index = int(found.group()) if found else 1
        if not 1 <= index <= len(alerts):
            return Reply(f"There are only {len(alerts)} alert(s).")
        a = alerts[index - 1]
        return Reply(f"Alert {index}: {a['rule']}, MITRE {a['mitre_technique']} {a['mitre_name']}. "
                     f"{a['description']} Why it matters: attackers scan to find open services to attack next. "
                     f"What to do: {a['recommendation']}")
    return Reply(HELP)
