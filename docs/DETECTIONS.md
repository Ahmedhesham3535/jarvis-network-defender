# Detections

Each rule is written the way a SOC writes a SIEM alert: there's a clear hypothesis, a threshold, a known false-positive story, and a next step for the analyst.

All alerts share the same CIM-style fields (`time`, `rule`, `severity`, `mitre_technique`, `mitre_name`, `src_ip`, `dest_ip`, `description`, `recommendation`, `detected_by`). They are written as JSON Lines to `output/alerts.jsonl`, one alert per line, which is the format Splunk's HTTP Event Collector expects.

---

## 1. Port scan: T1046 Network Service Discovery

**Hypothesis:** A host that sends connection attempts to many *different* ports on one target within a short window is mapping services. This is reconnaissance before an attack.

**Logic:**
```
TCP packets with SYN set and ACK not set
| stats dc(dest_port) by src_ip, dest_ip   over a sliding 60-second window
| where dc(dest_port) >= 20
```
- Implemented with a deque and a counter per (src, dst) pair, giving O(1) work per packet. The same code runs on capture files (`detections.py`) and live traffic (`guardian.py`).
- Severity: `low` (20–99 ports), `medium` (100–499), `high` (500+).
- Live mode has a 5-minute cooldown per pair, so one scan doesn't produce a flood of alerts.
- **Escalation:** a scan that keeps growing is re-alerted at the higher level (LOW → MEDIUM → HIGH) instead of being muted by the cooldown. It is never re-alerted lower during the same attack. After 10 quiet minutes, the next scan counts as a new attack. *(Added after the first live test: a phone's scan was alerted at 20 ports as LOW, and the cooldown then hid how big it got.)*

**False positives:** vulnerability scanners and network monitoring tools, and your own `nmap` tests. Jarvis notes when the scan comes *from this laptop*.

**Known evasion (by design):** slow scans below 20 ports per minute. Lowering the threshold catches more but raises noise. That trade-off is what alert tuning is about.

**Normal traffic doesn't trigger it:** hundreds of connections to the *same* port (e.g. 443 while browsing) count as one distinct port. This is covered by a test.

---

## 2. Network sweep (host discovery): T1018 Remote System Discovery

**Hypothesis:** Before attacking, an attacker maps which devices are alive (`nmap -sn`, `arp-scan`, apps like Fing). On a LAN, every "is this IP alive?" probe makes the scanner broadcast an ARP request (*who has 192.168.1.x?*). Broadcasts reach **every** device, so even a Wi-Fi laptop sees another device's sweep.

**Logic:**
```
ARP requests (op = who-has)
| stats dc(target_ip) by sender_mac   over a sliding 60-second window
| where dc(target_ip) >= 30
```
- Severity: `low` (30–99 IPs), `medium` (100+).
- Ignored: Jarvis's own device checks (this laptop's MAC) and the router's normal ARP upkeep.
- 5-minute cooldown per device.

**Why this rule exists:** the first live test used Fing's network scan from a phone. Jarvis stayed silent because a *sweep* isn't a *port scan*, and only the port-scan rule existed. That gap became this rule. A sweep usually comes before a port scan, so catching it gives earlier warning.

**False positives:** your own discovery tools, network inventory apps, some smart-home hubs. A normal device asks for only a handful of IPs (mostly the router).

---

## 3. Password guessing / brute force: T1110

**Hypothesis:** Someone trying password after password against a login service. Tools like Hydra open a **new connection for every guess**, so the attack has a clear shape: one machine, one target, **one login port**, many connection attempts. (A port scan is the opposite: many ports, few tries each.) The passwords themselves are encrypted (SSH, RDP) and invisible, but the shape isn't.

**Two speeds, three levels.** A human guessing likely passwords is slow (a few tries over minutes), while a tool is fast (many per second). A single 60-second window would miss the human, so there are two windows:

| Level | Rule | Meaning | MITRE |
|---|---|---|---|
| LOW | ≥ 5 attempts in **10 minutes** | Human password guessing | T1110.001 Password Guessing |
| MEDIUM | ≥ 10 attempts in **60 seconds** | Automated tool (Hydra, Medusa) | T1110 Brute Force |
| HIGH | ≥ 50 attempts in 10 minutes | Full-speed brute force | T1110 Brute Force |

```
SYN without ACK to an authentication port (21, 22, 23, 110, 143, 445, 1433, 3306, 3389, 5432, 5900)
| stats count by src_ip, dest_ip, dest_port   over sliding 60 s and 600 s windows
| eval level = case(count_600s>=50,"high", count_60s>=10,"medium", count_600s>=5,"low")
```

- **Escalation:** if a LOW attack speeds up, Jarvis raises a new MEDIUM or HIGH alert marked *escalated*, instead of the cooldown keeping it silent. It never re-alerts *lower* than before for the same attack.
- **Cooldown:** the same level for the same (attacker, target, port) at most once per 5 minutes.
- **Why 5 is reasonable here:** this laptop is not a server, so nobody should log in to it over the network at all. On a company file server this threshold would be far too noisy. Thresholds depend on the environment.
- **Tuning:**
  - Web ports (80/443) are excluded, because loading one page opens dozens of connections.
  - SMB (445) needs 15 / 30 / 100, because Windows opens many SMB connections on its own.
- **Correlation with host logs:** Jarvis counts **connections, not passwords**. One SSH connection can try about 6 passwords, while RDP is usually one per connection. The host sees every wrong password as Windows **Security event 4625** (Logon Type 10 for RDP). The matching Splunk alert, *"Brute Force - 5+ failed logons"*, uses the same threshold, so a network alert plus a host alert together confirm the attack.

**Known gaps:**
- A guesser who gets the password right in under 5 tries stays below the threshold. Host logs matter here.
- Guessing slower than 5 tries per 10 minutes evades the rule.
- A distributed attack (many source IPs, a few tries each) evades a per-source rule.
- On Wi-Fi, Guardian only sees attacks against or from this laptop.

---

## 4. ARP spoofing: T1557.002 Adversary-in-the-Middle: ARP Cache Poisoning

**Background:** ARP maps IP addresses to MAC addresses on a LAN and has no authentication. An attacker can broadcast "the router's IP is at *my* MAC". Victims then send their traffic through the attacker, who can read or change it.

**Logic:**
1. When Guardian starts, it learns the router's **real MAC with an active ARP check**, before trusting anything it overhears. This way an attacker who is already spoofing can't become the baseline.
2. For every ARP packet (requests and replies both carry "IP x is at MAC y"):
   - Another MAC claims the router's IP → **high**: "ARP spoofing".
   - Any other IP switches MAC within 10 minutes → **medium**: "ARP change (possible spoofing)". This also catches IP conflicts.
   - A switch after more than 10 minutes counts as normal DHCP address reuse and is **not** alerted.
3. Cooldown: 5 minutes per (IP, MAC) pair.

**False positives:** router replacement, failover setups, two devices with a static IP conflict.

**Response:** find the MAC in the router's client list and disconnect it. Don't log in to anything until it's resolved.

---

## 5. New device on the network: T1200 Hardware Additions

**Hypothesis:** You can't protect what you don't know. Any device that has never been seen before deserves a look. It could be a guest's phone, a new IoT gadget, or someone who has your Wi-Fi password.

**Logic:**
- The first scan is the **baseline**. Everything found then is "known", stored in `output/devices.json`.
- After that, a MAC address that isn't in the inventory triggers a **low** alert. Sightings can come from ARP traffic, DHCP requests (which often carry the device's hostname, e.g. `Galaxy-S24`), or the active check Guardian runs every 10 minutes.
- Broadcast and multicast MACs are ignored.

**Enrichment:**
- **Vendor**: looked up from the IEEE OUI list that ships with scapy (e.g. *Huawei*, *Raspberry Pi*).
- **Private (random) MAC**: if the "locally administered" bit is set, Jarvis says it's probably a phone or tablet. Modern iOS and Android use a random MAC per Wi-Fi network.
- **Name**: reverse DNS from the router, or the DHCP hostname. This is attacker-controlled text, so it is stripped of control characters, length-limited, and treated as untrusted data by the AI brain.

---

## 6. Cleartext protocol observations (captures)

HTTP, FTP, Telnet, POP3, IMAP and similar protocols send data, sometimes credentials, unencrypted. Jarvis reports them as *observations* (not attacks) with advice. Known-benign cleartext is tuned out using `domains.py`, for example certificate revocation checks (OCSP) and Windows/Android connectivity checks.

---

## Testing the detections in your own lab

> Only on networks and machines you own. ARP spoofing is a real attack technique. Run it briefly, on your own network, against your own laptop.

| Rule | How to trigger it | Expected |
|---|---|---|
| Password guessing | From a machine you own: `hydra -l testuser -P small_list.txt rdp://<laptop-ip>` (or `ssh://`), against **your own test account** | `[LOW → MEDIUM/HIGH] Password guessing / Brute force · T1110`. Correlate with event 4625 in Splunk |
| Network sweep | Fing → **Scan** (device list) from your phone, or `sudo nmap -sn 192.168.1.0/24` from Kali | `[LOW/MEDIUM] Network sweep (host discovery) · T1018` |
| Port scan | From another machine you own (e.g. Kali in *bridged* mode): `nmap -sS <laptop-ip>` | `[MEDIUM/HIGH] Port scan · T1046` and a spoken alert |
| New device | Connect a phone that Jarvis hasn't seen before, or turn Wi-Fi off and on with a new private MAC | `[LOW] New device on the network · T1200` |
| ARP spoofing | From Kali: `sudo arpspoof -i eth0 -t <laptop-ip> <router-ip>` (dsniff), or Bettercap's `arp.spoof`. Stop it after a few seconds. | `[HIGH] ARP spoofing · T1557.002`: "Someone is impersonating your router." |
| Capture rules | Click **Create demo captures**, then analyze `demo_port_scan.pcap` and `demo_bruteforce.pcap` | 300-port scan (T1046); 60-attempt SSH brute force (T1110, HIGH, status RED) |

The automated tests (`tests/test_v06.py`) build these same attacks from real scapy packets and run them through the live sensor's packet handler.


## Per-network profiles and Evil Twin (T1557.004) — v0.10

**Why:** a laptop moves between networks that all look alike (192.168.1.x, router at .1). On a friend's Wi-Fi, Jarvis compared every device with the home list and called that network's router "new". The fix is the same idea as asset inventory in a SOC: *know which environment you're in before judging what's normal.*

**Identity of a network = the router's MAC address**, learned by the active ARP check at Guardian start (the same check that protects against baseline poisoning). IPs and subnets repeat everywhere; the router's hardware address doesn't. The Wi-Fi name (SSID, from `netsh wlan show interfaces`) is stored for display only, because anyone can name a network anything.

**Learning mode:** the first time Jarvis sees a network, it records its devices for 10 minutes without new-device alerts. Every attack rule keeps running: an ARP spoof in a café is the attack you're most likely to meet, so it's never muted. The first network Jarvis ever sees (normally home) is trusted at once; others can be trusted with the HUD button.

**Evil Twin:** if you connect to a Wi-Fi whose **name** belongs to a *trusted* network, but the **router MAC** is one Jarvis has never seen for it, Jarvis raises *Known Wi-Fi name, unknown router* (MEDIUM, T1557.004). That is what a fake access point looks like from the victim's side. Expected false positives: a new router, or a mesh/extender node with its own MAC. Trusting the network once fixes it. Names of *untrusted* networks don't trigger it (big public Wi-Fi often has many access points with one name).

**Switching networks while running:** every 30 s Guardian re-reads the routing table and SSID. If the IP, router, subnet or SSID changed, it switches profiles and re-runs the router check. A change of adapter (Wi-Fi → cable) needs a Guardian restart, and Jarvis says so.

**Limits:** an attacker who clones the real router's MAC *and* the SSID defeats the evil-twin check (it then looks like home). ARP spoofing and the encrypted-Wi-Fi handshake (WPA2/3) are the remaining protections there.
