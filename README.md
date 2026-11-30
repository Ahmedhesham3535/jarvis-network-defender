# J.A.R.V.I.S. — Network Defense Assistant

**A voice-driven blue-team assistant that watches my home lab network, detects attacks live, maps them to MITRE ATT&CK, and explains them out loud like a SOC analyst.**

![Python](https://img.shields.io/badge/python-3.11%2B%20(tested%203.14)-blue)
![Platform](https://img.shields.io/badge/platform-Windows%2011-informational)
![Tests](https://img.shields.io/badge/tests-107%20passing-brightgreen)
![License](https://img.shields.io/badge/license-MIT-lightgrey)
![MITRE](https://img.shields.io/badge/MITRE%20ATT%26CK-T1046%20%7C%20T1018%20%7C%20T1110%20%7C%20T1557.002%20%7C%20T1200-red)
![Status](https://img.shields.io/badge/status-work%20in%20progress-orange)

> 🚧 **Work in progress.** Jarvis is under active development (current version **v0.10.0**). The core IDS works and has been tested against real attacks on my home network, and alerts now flow into Splunk. More detections and *Ultron* (the attacker) are next. See the [roadmap](#roadmap).

![Jarvis SOC command center](docs/images/hud.jpg)
*The SOC command-center HUD (demo scenario): a lab VM sweeps the network, port-scans the laptop (escalating LOW → HIGH), then brute-forces RDP. The radar shows the attacker, the MITRE board lights up the techniques that fired.*

Jarvis is the **defender** half of my *Jarvis vs Ultron* purple-team project. Ultron, the attacker, is next. I'm a cybersecurity student training to become a SOC analyst. I built Jarvis to learn detection engineering by doing it: reading packets, writing detection rules, tuning false positives, and writing alerts that a Tier-1 analyst could act on.

---

## What it does

| Feature | What happens |
|---|---|
| 🛡 **Guardian mode** (live) | Watches the network in real time (scapy + Npcap) and **speaks up** when it detects a port scan, a network sweep, password guessing / brute force, ARP spoofing / man-in-the-middle, or a new device joining the network. |
| 📡 **Who's on my Wi-Fi** | Scans *your own* private network, identifies every device (vendor lookup from the IEEE list, phone detection via private MACs, router/DHCP names), keeps an asset inventory, and flags devices it has never seen before. |
| 🔍 **Capture analysis** | Analyzes `.pcap`/`.pcapng` files: top talkers, services, DNS, HTTPS sites (TLS SNI), cleartext HTTP/FTP/Telnet, and port scans. Produces a GREEN/AMBER/RED status, a spoken briefing, and an HTML report. |
| 🧠 **AI analyst brain** | Answers questions about your traffic in plain English. Runs **local by default** (Ollama, `qwen3.5`); **Claude** (Haiku / Sonnet) is an optional opt-in cloud brain. |
| 🖥 **SOC command-center HUD** | A live radar of your network (attackers pulse red), threat level, alert feed, MITRE ATT&CK coverage board, sensor activity graph and the Jarvis console, served by a hardened local server. |
| 🎙 **Voice in, voice out** | Wake word *"Jarvis"* or push-to-talk (offline Vosk speech recognition), a neural British voice (offline Piper TTS), streaming speech, and *"Jarvis, stop"* to interrupt. |
| 📄 **SOC-style alerts** | Every alert has severity, MITRE technique, evidence, and a recommended next step. Field names follow Splunk's CIM. Alerts are saved as JSON Lines and sent to **Splunk** over HEC, where they are correlated with Windows logs ([setup](docs/SPLUNK.md)). |

![Capture analysis of a demo port scan](docs/images/capture-analysis.jpg)
*Analyzing a demo capture: a 300-port scan detected as T1046, plus cleartext FTP/Telnet observations.*

---

## Detections

| Rule | MITRE ATT&CK | Logic (in Splunk terms) | Where |
|---|---|---|---|
| Port scan | **T1046** Network Service Discovery | `SYN without ACK \| stats dc(dest_port) by src, dest over a sliding 60 s \| where dc >= 20` | capture + live |
| Password guessing / brute force | **T1110.001** / **T1110** | Repeated new connections to one login port (SSH, RDP, SMB, FTP…). Two speeds: **5 in 10 min** = human guessing (LOW), **10 in 60 s** = automated tool (MEDIUM), **50+** = HIGH. Escalates as the attack grows. | capture + live |
| Network sweep (host discovery) | **T1018** Remote System Discovery | One device sends ARP "who has?" for ≥ 30 different IPs within 60 s. Visible to every host because ARP requests are broadcast. | live |
| ARP spoofing of the router | **T1557.002** ARP Cache Poisoning | Another MAC claims the router's IP. The router's real MAC is learned from an **active check first**, so an attacker can't become the "truth". | live |
| ARP change / IP conflict | **T1557.002** | The same IP flips to a different MAC within 10 minutes. A slower change counts as normal DHCP reuse and is ignored. | live |
| New device on the network | **T1200** Hardware Additions | A MAC address not in **this network's** inventory appears (via ARP, DHCP or a scan). Each network has its own list, keyed by the router's MAC; unknown networks get 10 minutes of quiet learning. | live + scan |
| Known Wi-Fi name, unknown router | **T1557.004** Evil Twin | The SSID of a trusted network is answered by a router MAC Jarvis has never seen for it: a fake access point with your network's name. | live |
| Cleartext protocols | (observation) | HTTP/FTP/Telnet/POP3/IMAP seen, with known-safe-over-HTTP services (OCSP, connectivity checks) tuned out. | capture |

Every rule has a **cooldown**, so one attack produces one alert instead of a thousand, and **escalation**, so a growing attack is upgraded (LOW → MEDIUM → HIGH) instead of being muted. Details, tuning and lab test steps are in [docs/DETECTIONS.md](docs/DETECTIONS.md).

---

## How it works

```mermaid
flowchart LR
    subgraph Sensors
        A[pcap file] --> R[reader.py<br/>scapy → PacketEvent]
        L[Live traffic<br/>Npcap] --> G[guardian.py<br/>Guardian sensor]
        S[ARP sweep<br/>own LAN only] --> I[inventory.py<br/>asset inventory]
    end
    R --> D[detections.py<br/>rules]
    G --> LD[LiveDetector<br/>scan · ARP spoof · new device]
    G --> I
    D --> AL[alerts.py<br/>CIM-style alerts + MITRE]
    LD --> AL
    AL --> J[(alerts.jsonl)]
    AL --> SP[siem.py<br/>HEC sender + spool] --> SPL[(Splunk<br/>index=jarvis)]
    AL --> UI[app.py<br/>dark GUI]
    UI --> V[voice.py<br/>Piper TTS]
    E[ears.py<br/>Vosk STT] --> UI
    UI --> B[brain.py<br/>Ollama local / Claude opt-in]
```

The rules are pure Python over a small `PacketEvent` dataclass. They don't touch scapy, the network or files, so each rule is unit-tested with fake events. Only `reader.py` and `guardian.py` talk to scapy. More in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

### The HUD's local server

The interface is a web page shown in an Edge app window, so Jarvis runs a tiny web server, and I treated that server as attack surface:

- It listens on **127.0.0.1 only**, on a random port, so nothing on the Wi-Fi can connect.
- Every API call needs a **random session token**. The token reaches the page in the URL *fragment*, which browsers never send to servers, and travels back in a custom header.
- **CORS preflights are always refused**, so a malicious website you visit can't make your browser drive Jarvis.
- The **Host header must be `127.0.0.1:<port>`**, which blocks DNS rebinding.
- Only a **whitelist of 3 UI files** is served (no directory listing or `..` paths), behind a strict **Content-Security-Policy**.
- Everything that came from the network is rendered with `textContent`, never as HTML, so a hostile hostname can't inject script into the HUD.
- The Edge window runs **InPrivate with sync disabled**.

`tests/test_hud.py` attacks the server: missing or wrong token, DNS rebinding, path traversal, CORS preflight, oversized and malformed bodies.

---

## Security by design

A security tool must not become the weakest link. Full threat model: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

- **Prompt-injection defense.** Domain names, HTTP paths and DHCP hostnames come from the network, which an attacker controls. They are wrapped in `<<<UNTRUSTED_CAPTURE_DATA>>>` blocks, and the model is told never to follow instructions inside them.
- **The AI can't act.** The model only produces text. Actions (scan, Guardian on/off, analyze) are chosen by a fixed allowlist of keyword rules on *your* message, never by the model.
- **Local by default.** Speech recognition, voice and the default brain all run on the laptop. The Claude brain is opt-in. The key is read only from the `ANTHROPIC_API_KEY` environment variable and sent only to `api.anthropic.com`, and error messages never contain it.
- **Scan guardrails.** Jarvis only scans RFC 1918 private networks of at most 1024 addresses. It refuses public ranges.
- **No packet storage.** Live traffic is never saved, only alerts and the device inventory. Captures, outputs, models and `.env` are git-ignored.
- **Injection-safe output.** The HTML report is escaped and has a strict CSP. Windows SAPI speech uses the plain-text flag, so captured text can't inject speech markup. Hostnames are stripped of control characters.

---

## Quick start (Windows)

1. **Prerequisites:** Python 3.11+ ([python.org](https://www.python.org/downloads/), tick *Add to PATH*) and **Npcap** (installed with [Wireshark](https://www.wireshark.org/), or from [npcap.com](https://npcap.com/)).
   Optional: [Ollama](https://ollama.com/) for the local AI brain.
2. Double-click **`setup.bat`**. It creates a virtual environment, installs the requirements and the optional neural voice, and runs the self-tests.
3. Double-click **`Jarvis.bat`** to open the SOC command-center HUD. **`Jarvis Classic.bat`** opens the original window, which also has the one-time download buttons for the brain, ears and voice.
4. Something not working? Run **`doctor.bat`**. It checks every component (mic, models, Ollama, voice, network, live capture) and writes `output/doctor.log`.

Optional settings (environment variables, never in code):

| Variable | Purpose |
|---|---|
| `JARVIS_USER` | Your name (how Jarvis addresses you) |
| `ANTHROPIC_API_KEY` | Enables the optional Claude brain. Set a spend limit in the Anthropic console. |
| `JARVIS_MODEL` | Default local Ollama model |

## Talking to Jarvis

Say **"Jarvis, …"** (wake word) or click **Talk**:

| Say | Jarvis does |
|---|---|
| "who's on my Wi-Fi?" / "scan my network" | Device scan and spoken summary |
| "guardian on" / "watch my network" | Starts live monitoring |
| "stop watching" / "guardian off" | Stops monitoring |
| "analyze" / "brief me" / "open report" | Capture analysis and briefing |
| "what is ocsp.digicert.com?" | Explains a domain (built-in domain intel) |
| "is anything weird on my network?" | AI analyst answer based on the live state |
| "Jarvis, stop" | Interrupts speech |

---

## Honest scope

- **What a Wi-Fi laptop can see:** all of its own traffic, plus broadcast traffic (ARP, DHCP) from everyone. Guardian therefore detects attacks **on this laptop** and on the shared LAN (new devices, ARP spoofing). It **cannot** see traffic between two other devices; that needs a network tap, a mirror (SPAN) port, or a sensor on the router.
- Detections are threshold rules, not ML. A slow scan (under 20 ports per minute) evades the port-scan rule by design. This is the same trade-off as tuning a SIEM alert.
- Built and tested on Windows 11. The detection engine is cross-platform; the GUI, voice and launchers target Windows.

## Responsible use

Jarvis is a **defensive** tool for networks you own or are authorized to monitor. Monitoring other people's networks or traffic without permission is illegal in most countries. The lab tests in the docs (nmap, ARP spoofing) are for your **own isolated lab** only.

---

## Project structure

```
hud.py              starts Jarvis + the HUD (Edge app window)
ui/                 the SOC command-center HUD (HTML/CSS/JS, no external dependencies)
app.py              Jarvis Classic (customtkinter window)
main.py             command-line analysis
jarvis/
  core.py           JarvisCore: everything Jarvis does, with no UI (state + events + actions)
  hud_server.py     hardened 127.0.0.1-only server for the HUD
  reader.py         pcap / live packet → PacketEvent (only scapy touchpoint with guardian.py)
  detections.py     rules shared by files and live: port scan (T1046), brute force (T1110)
  guardian.py       live sensor + LiveDetector (T1046, T1018, T1110, T1557.002, T1200)
  inventory.py      device inventory, ARP sweep, baseline / new-device logic
  netinfo.py        local network discovery, vendor lookup, scan guardrails
  analyzer.py       summary, observations, status, spoken briefing
  alerts.py         CIM-style alerts → alerts.jsonl
  siem.py           Splunk HEC sender: batching, disk spool, heartbeat, token safety
  report.py         HTML report (escaped, CSP)
  brain.py          AI analyst: Ollama (local) or Claude (opt-in), streaming
  ears.py           Vosk speech recognition, wake word, barge-in
  voice.py          Piper neural TTS → SAPI → pyttsx3 fallback
  assistant.py      command allowlist (intents)
  domains.py        domain intelligence (who owns ocsp.*, gvt1.com, …)
tests/              137 unit tests (fake Ollama/Claude servers, real scapy packets)
tools/doctor.py     diagnostics
docs/               architecture, detections, threat model, Splunk setup + searches
```

## Testing

```bash
.venv\Scripts\python -m unittest discover tests
```

The tests use synthetic packets: SYN scans, ARP spoofing and DHCP with hostnames go through the same code path as live capture. Fake Ollama and Claude HTTP servers test the brain without a network or a real key.

## Roadmap

- [x] Capture analysis, port-scan detection, HTML report (v0.1–v0.2)
- [x] Local AI brain, domain intelligence (v0.3)
- [x] Voice commands, wake word, neural voice, interruptible streaming speech (v0.4–v0.5)
- [x] Optional Claude brain (v0.5.1)
- [x] **Guardian live monitoring + device inventory** (v0.6)
- [x] **Splunk** via HTTP Event Collector, with a network + host brute-force correlation (v0.9)
- [ ] Daily SOC briefing built from Splunk searches
- [x] **Per-network profiles** + Evil Twin detection (T1557.004) (v0.10)
- [x] **Brute force / password guessing (T1110)** with two-speed detection and escalation (v0.7)
- [x] **SOC command-center HUD** with a hardened local server (v0.8)
- [ ] More detections: cleartext credentials (T1040), SYN flood (T1498), DNS tunneling (T1071.004), beaconing
- [ ] Threat-intel enrichment (domain age, IP reputation)
- [ ] **Ultron**, the attacker, and a *Jarvis vs Ultron* detection-coverage scorecard

See [CHANGELOG.md](CHANGELOG.md) for version history.

---

**Author:** Ahmed Hesham, Computer Science (Cybersecurity) student at AAST · [GitHub @Ahmedhesham3535](https://github.com/Ahmedhesham3535)

Licensed under the [MIT License](LICENSE).
