# Changelog

## v0.10.0 — Per-network profiles (2026-11-30)
- Found in real use: on a friend's Wi-Fi (also 192.168.1.x, also a Huawei router), Jarvis compared every device with the home list and raised "new device" for that network's router. One baseline for every network doesn't work for a laptop.
- Each network now has its own device list, identified by the **router's MAC address** (IP ranges repeat everywhere); the Wi-Fi name (SSID) is kept for display.
- **Learning mode:** on a network Jarvis has never seen, it learns the devices for 10 minutes without new-device alerts. Every attack rule (scans, sweeps, brute force, ARP spoofing) stays on.
- **New detection: Known Wi-Fi name, unknown router (T1557.004 Evil Twin).** A trusted network's name answered by a router Jarvis has never seen for it raises a MEDIUM alert.
- Guardian notices moving to another Wi-Fi within about 30 seconds and switches profiles without a restart.
- HUD: network name with trusted / learning / not trusted badge, and a **Trust this network** button. Live alerts carry a `network` field (searchable in Splunk).
- The old single device list is kept as "Home" and claimed automatically when its router answers.
- 13 new tests (137 total).

## v0.9.0 — Splunk integration (2026-11-29)
- `jarvis/siem.py`: every live and capture alert is sent to Splunk's HTTP Event Collector (`index=jarvis`, sourcetype `jarvis:alert`).
  - Detection never waits for Splunk: a background sender batches up to 50 events per request.
  - Nothing is lost when Splunk is down: failed batches go to `output/siem_spool.jsonl` (capped at 5 MB) and are replayed automatically.
  - Heartbeat every 5 minutes (`jarvis:health`), so Splunk can alert when the sensor goes silent (T1562, Impair Defenses).
- Token safety: `JARVIS_HEC_TOKEN` environment variable only, never logged or shown; cleartext http refused to other machines; certificate verification for remote Splunk; no proxies; no redirects.
- HUD: SIEM chip and a SIEM row with a **Test** button; Splunk errors are explained in plain words (token rejected, index missing, offline · N waiting).
- `docs/SPLUNK.md`: 5-minute setup (least-privilege token, firewall rule), plus searches: all alerts, **confirmed brute force** (Jarvis T1110 + Windows 4625 from the same IP), brute force that succeeded, sensor went silent, top attackers.
- `Connect Splunk.bat`: type your Splunk login once, and it fetches the `jarvis` HEC token from Splunk's local API and saves it as `JARVIS_HEC_TOKEN`; the token is never shown, copied or written to a file.
- Normal shutdown sends a final `status=stopping` heartbeat, so the sensor-silence alert fires only when Jarvis stops without saying goodbye (killed, crashed, laptop asleep).
- Saved Splunk alerts (every 5 min): *Confirmed brute force (network + host)*, *High severity alert*, *Sensor went silent (T1562)*.
- The SIEM **Test** button looks for the token again, so a token added after Jarvis started works without a restart.
- 17 new tests (124 total) against a fake HEC server, including token-leak, redirect and proxy checks.

## v0.8.1 — HUD fit and safety (2026-11-28)
- The right column fits shorter screens (laptops at 125–150% scaling): the MITRE board shows all techniques, the sensor graph shrinks to fit, and scrollbars are thin and themed.
- Fix: reloading the HUD window kept no token and silently fell back to demo mode, showing made-up alerts. The token now survives a reload (sessionStorage, dies with the window), and demo mode only runs when explicitly requested (#demo or file://).

## v0.8.0 — SOC command-center HUD (2026-11-28)
- New interface: a dark SOC console in an Edge app window.
  - Live network radar: this laptop in the center, router and devices around it, attackers pulse red, and the sweep turns only while Guardian runs.
  - Threat level (live alerts only), alert feed with escalation markers, MITRE ATT&CK coverage board, sensor activity graph, Jarvis console with Talk/Stop.
  - Capture library: analyze any pcap in captures/ without a file dialog.
  - Capture-file alerts never drive the live threat level or the radar. A capture gets its own verdict in the headline.
- `jarvis/core.py`: JarvisCore holds all app logic with no UI (snapshot + event stream + actions), so the interface can change without touching detection.
- `jarvis/hud_server.py`: 127.0.0.1-only server with a random session token (URL fragment + custom header), Host check against DNS rebinding, refused CORS preflights, whitelisted files, strict CSP, body size limit.
- Edge window runs InPrivate with sync and implicit sign-in disabled.
- `Jarvis.bat` opens the HUD; `Jarvis Classic.bat` opens the original window.
- 13 new tests (107 total), including attacks on the local server.

## v0.7.1 — Port-scan escalation (2026-11-28)
- Live port scans escalate LOW (20+ ports) → MEDIUM (100+) → HIGH (500+) as they grow, instead of staying
  at the level of the first alert. Spoken: "The port scan from X is growing."
- Both escalating rules (port scan, brute force): never re-alert lower during the same attack; after 10 quiet
  minutes the next attack is judged on its own.
- 4 new tests (94 total).

## v0.7.0 — Brute force detection (2026-11-28)
- New rule: **password guessing / brute force (T1110.001 / T1110)** for capture files and live Guardian.
  - Two speeds: ≥5 attempts in 10 min (human guessing, LOW) and ≥10 in 60 s (automated tool, MEDIUM); ≥50 = HIGH.
    The slow window was added after asking "what about a person trying 5 passwords by hand?"
  - Escalation: a growing attack is re-alerted at the higher level; never re-alerted lower.
  - Tuning: web ports excluded; SMB needs more evidence (15/30/100).
  - Recommendation points to Windows event 4625 (Logon Type 10 for RDP) for host-side confirmation.
- Shared `BruteForceDetector` in detections.py: one implementation for live traffic and pcap files.
- Capture alerts are now sorted most-serious first.
- `demo_bruteforce.pcap`: a simulated Hydra SSH attack.
- 13 new tests (90 total).
- Fix: background threads now hand results to the screen through a queue drained by the main thread. Before, calling Tk from other threads could silently drop updates (e.g. "BRAIN: checking…" stuck at startup).

## v0.6.2 — Polish after live tests (2026-11-27)
- Live-tested on a home network: a phone's network sweep (T1018) and port scan (T1046) were both detected.
- Speech recognition ignores background noise heard as filler words ("the", "uh").
- Clearer alert wording ("in under a second", no doubled brackets).

## v0.6.1 — Network sweep rule (2026-11-27)
- New live rule: **network sweep / host discovery (T1018)**, one device asking ARP "who has?" for ≥ 30 IPs in 60 s.
  Found during the first live test: a Fing network scan from a phone was not detected because only a port-scan rule existed.
- `debug_guardian.bat` / `tools/sniff_debug.py`: captures everything for 60 s, replays it through the real detector and explains what the Wi-Fi card saw.

## v0.6.0 — Guardian (2026-11-27)
- **Guardian mode:** live monitoring with scapy + Npcap (BPF-filtered to ARP, DHCP and TCP SYN).
  - Live port scan detection (T1046) with a cooldown
  - ARP spoofing detection (T1557.002); the router MAC is learned by an active check before passive traffic is trusted
  - New device alerts (T1200) from ARP, DHCP (with hostname) and a 10-minute active check
  - Spoken, rate-limited alerts; alert cards; live stats
- **Device inventory ("who's on my Wi-Fi"):** ARP sweep restricted to small private ranges, IEEE vendor lookup, private-MAC (phone) detection, reverse-DNS names, baseline + new-device logic, stored in `output/devices.json`.
- Voice/text commands: "scan my network", "guardian on", "stop watching".
- The AI brain receives the live network state (as untrusted data).
- Doctor checks network detection and live capture.
- Fix: the speech recognizer no longer mistakes Jarvis's own voice for the user (chunks are tagged at record time, and the recognizer resets after Jarvis speaks).
- 20 new tests, including real scapy ARP-spoof, SYN-scan and DHCP packets through the live handler.

## v0.5.1 — Claude brain (2026-11-27)
- Optional Claude Haiku / Sonnet brain: opt-in, key from environment variable only, fixed endpoint, streaming, privacy notice, key never in errors.

## v0.5.0 — Jarvis voice (2026-11-27)
- Neural British voice (Piper, offline) with SAPI/pyttsx3 fallback.
- Streaming speech: sentences are spoken while the brain is still writing.
- Interrupt with "Jarvis, stop", "stop", or the Talk button.
- Sharper persona: composed British assistant and mentor.

## v0.4 — Ears (2026-11-26)
- Offline speech recognition (Vosk), wake word "Jarvis", push-to-talk, zip-slip-safe model download.
- Windows SAPI voice via COM with the plain-text (no XML) flag.

## v0.3 — Brain (2026-11-26)
- Local AI brain via Ollama (localhost only), untrusted-data prompt-injection defense, keyword fallback.
- Domain intelligence; tuning of safe-over-HTTP services (OCSP, connectivity checks).
- `doctor.bat` diagnostics.

## v0.2 — Analyst (2026-11-26)
- DNS, TLS SNI and cleartext HTTP parsing; services, conversations, observations, GREEN/AMBER/RED status.
- Spoken briefing and HTML report (escaped, CSP).

## v0.1 — First detection (2026-11-26)
- pcap reader, port scan rule (T1046), CIM-style JSONL alerts, dark GUI, offline voice, demo captures.
