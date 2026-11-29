# Architecture

## Design principles

1. **One job per file.** Readers turn packets into events, rules turn events into findings, `alerts.py` turns findings into alerts, and the UI only displays.
2. **Rules don't know about scapy.** Detection logic works on a tiny `PacketEvent` dataclass. Each rule can be tested with hand-made events, and new sources (Zeek logs, Splunk) can feed the same rules later.
3. **Code computes, the AI explains.** Numbers, severities and actions come from deterministic code. The language model only turns them into sentences and answers questions.
4. **Local first.** Everything runs on the laptop unless the user explicitly opts in to a cloud brain.

## Engine and interfaces

```
 Edge app window (ui/: HTML/CSS/JS)  <--HTTP, 127.0.0.1 + token-->  hud_server.py  -->  JarvisCore (core.py)
 Jarvis Classic window (app.py)  ------------------------------------------------------>  same engine modules
```

`JarvisCore` holds everything Jarvis does (Guardian, rules, brain, voice, ears, alerts) and exposes three things:
- `snapshot()`: the whole screen state as JSON-ready data,
- `events_since(n)`: new log lines, alerts and speech-recognition partials,
- `action(name, args)`: an allowlisted set of commands.

The HUD polls `/api/poll` every 0.7 s and draws. It holds no logic of its own, which is why the interface could be rebuilt without touching the detection engine.

## Data flow

```mermaid
sequenceDiagram
    participant Net as Network (Npcap)
    participant G as Guardian (sensor thread)
    participant LD as LiveDetector
    participant Inv as Inventory
    participant UI as GUI (main thread)
    participant V as Voice

    Note over G: start(): active ARP check → learn router MAC, baseline devices
    Net->>G: packet (BPF: ARP, DHCP, TCP SYN only)
    alt ARP
        G->>LD: feed_arp(ip, mac)
        LD->>Inv: observe(mac) → new?
    else DHCP
        G->>LD: feed_device(mac, hostname)
    else TCP SYN
        G->>LD: feed_event(PacketEvent)
    end
    LD-->>G: alerts (with cooldown)
    G-->>UI: after(0, _live_alert)   (thread-safe hand-off)
    UI->>UI: save to alerts.jsonl, alert card, status colour
    UI->>V: spoken alert (rate-limited)
```

## Threads

| Thread | Work | Talks to the UI via |
|---|---|---|
| Main (Tk) | GUI, intent routing | — |
| Guardian sniffer | scapy `AsyncSniffer` callback | `after(0, …)` |
| Guardian sweeper | ARP check every 10 min | `after(0, …)` |
| Scan / analysis workers | device scan, pcap analysis | `after(0, …)` |
| Brain | streaming answer from Ollama/Claude | `voice.say` per sentence + `after` |
| Ears | microphone → Vosk; each chunk tagged "recorded while Jarvis was speaking?" | `after(0, …)` |
| Voice | sentence queue → Piper/SAPI audio, interruptible between 0.2 s chunks | — |
| SIEM sender | queue → batched HEC POSTs, spool on failure, heartbeat every 5 min | `log()` events only |

Tk widgets are only touched on the main thread. Every worker hands results over with `after(0, …)`.

## Modules

| Module | Responsibility |
|---|---|
| `models.py` | `PacketEvent` dataclass |
| `reader.py` | `read_capture()` for files, `to_event()` for any scapy packet (used live too) |
| `parsers.py` | TLS ClientHello SNI, HTTP request line, hostname cleaning |
| `detections.py` | capture-file rules (port scan) |
| `guardian.py` | `LiveDetector` (pure logic) + `Guardian` (sensor) |
| `inventory.py` | device store, ARP sweep, reverse DNS, baseline and new-device logic |
| `netinfo.py` | active interface/IP/router/subnet, vendor lookup, random-MAC test, scan guardrails |
| `analyzer.py` | capture summary, observations, status, narration, briefing |
| `alerts.py` | alert schema (CIM-style), JSONL output |
| `siem.py` | Splunk HEC sender: queue, batches, disk spool + replay, heartbeat, TLS/token rules |
| `report.py` | HTML report |
| `brain.py` | system prompt, untrusted-data context, Ollama + Claude streaming, sentence splitter |
| `ears.py` | Vosk recognizer, wake word, push-to-talk, barge-in ("Jarvis, stop") |
| `voice.py` | Piper → SAPI → pyttsx3, sentence queue, interrupt |
| `assistant.py` | intent allowlist (what typed or spoken commands can trigger) |
| `domains.py` | built-in knowledge of common domains (owner, purpose, safe-over-HTTP) |

## Alert schema

```json
{
  "alert_id": "uuid",
  "time": "2026-11-27T14:21:07+00:00",
  "rule": "ARP spoofing",
  "severity": "high",
  "mitre_technique": "T1557.002",
  "mitre_name": "Adversary-in-the-Middle: ARP Cache Poisoning",
  "src_ip": "192.168.1.1",
  "dest_ip": "192.168.1.2",
  "description": "...",
  "recommendation": "...",
  "source_file": "live",
  "detected_by": "Jarvis Guardian",
  "src_mac": "...",
  "previous_mac": "..."
}
```

Field names follow Splunk's Common Information Model, so alerts go to HEC without renaming (see [SPLUNK.md](SPLUNK.md)).
