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
- Live mode has a 5-minute cooldown per pair, so one scan gives one alert.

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

## 3. ARP spoofing: T1557.002 Adversary-in-the-Middle: ARP Cache Poisoning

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

## 4. New device on the network: T1200 Hardware Additions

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

## 5. Cleartext protocol observations (captures)

HTTP, FTP, Telnet, POP3, IMAP and similar protocols send data, sometimes credentials, unencrypted. Jarvis reports them as *observations* (not attacks) with advice. Known-benign cleartext is tuned out using `domains.py`, for example certificate revocation checks (OCSP) and Windows/Android connectivity checks.

---

## Testing the detections in your own lab

> Only on networks and machines you own. ARP spoofing is a real attack technique. Run it briefly, on your own network, against your own laptop.

| Rule | How to trigger it | Expected |
|---|---|---|
| Network sweep | Fing → **Scan** (device list) from your phone, or `sudo nmap -sn 192.168.1.0/24` from Kali | `[LOW/MEDIUM] Network sweep (host discovery) · T1018` |
| Port scan | From another machine you own (e.g. Kali in *bridged* mode): `nmap -sS <laptop-ip>` | `[MEDIUM/HIGH] Port scan · T1046` and a spoken alert |
| New device | Connect a phone that Jarvis hasn't seen before, or turn Wi-Fi off and on with a new private MAC | `[LOW] New device on the network · T1200` |
| ARP spoofing | From Kali: `sudo arpspoof -i eth0 -t <laptop-ip> <router-ip>` (dsniff), or Bettercap's `arp.spoof`. Stop it after a few seconds. | `[HIGH] ARP spoofing · T1557.002`: "Someone is impersonating your router." |
| Capture rules | Click **Create demo captures**, then analyze `demo_port_scan.pcap` | 300-port scan detected, plus FTP/Telnet observations |

The automated tests (`tests/test_v06.py`) build these same attacks from real scapy packets and run them through the live sensor's packet handler.
