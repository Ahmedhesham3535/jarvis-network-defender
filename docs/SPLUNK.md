# Jarvis → Splunk

Jarvis sends every alert (live Guardian alerts and capture-file alerts) to Splunk through the
**HTTP Event Collector (HEC)**, plus a heartbeat every 5 minutes. In Splunk the alerts sit next
to your Windows logs, so a network detection can be *confirmed* by what the host recorded.

```
Guardian / capture analysis ──► queue ──► SIEM sender ──HTTPS──► Splunk HEC :8088 ──► index=jarvis
                                             │
                                             └── Splunk down? ──► output/siem_spool.jsonl ──► replayed later
```

| sourcetype | what | source |
|---|---|---|
| `jarvis:alert` | one event per alert, same CIM-style fields as `output/alerts.jsonl` | `jarvis:guardian` (live) or `jarvis:capture:<file>` |
| `jarvis:health` | heartbeat: alive, version, Guardian running, packets inspected | `jarvis:heartbeat` |

Capture-file alerts keep the **original packet time**, so an old capture lands at its old date
in Splunk. Search with a wide time range (or `source="jarvis:capture:*"`) to see them.

## Setup (once, about 5 minutes)

**1. Create the index.** Splunk → Settings → Indexes → New Index → name `jarvis`,
max size 1 GB → Save.

**2. Turn on HEC.** Settings → Data inputs → HTTP Event Collector → **Global Settings**:
All Tokens *Enabled*, Enable SSL *checked*, HTTP Port *8088* → Save.

**3. Create the token.** On the same page → **New Token** → Name `jarvis` → Next →
*Selected Allowed Indexes*: `jarvis` **only**, *Default Index*: `jarvis` → Review → Submit.
Splunk shows the token value.

Least privilege: this token can only *write* to `index=jarvis`. If it ever leaks, someone can
add fake events to that index, but they can't read your data or touch the `windows` index.

**4. Give Jarvis the token, as an environment variable, never in code.**
Easiest: double-click **`Connect Splunk.bat`** and type your Splunk username and password. It asks
Splunk's API on this machine for the `jarvis` token and saves it for your Windows account; the
token is never shown, copied or written to a file. Or by hand:
Start menu → "Edit environment variables for your account" → New →
Name `JARVIS_HEC_TOKEN`, Value: the token → OK.

Don't use `setx` in PowerShell for this: PowerShell saves every command you type to a history file
(`ConsoleHost_history.txt`), and the token would sit there in plain text.

**5. Keep HEC local.** Splunk listens on 8088 on *every* network interface, so anyone on your
Wi-Fi could reach it. Block it from the network (loopback traffic from Jarvis is not affected).
In an **administrator** Command Prompt:

```
netsh advfirewall firewall add rule name="Splunk HEC - local only" dir=in action=block protocol=TCP localport=8088
```

**6. Restart Jarvis.** The HUD's **SIEM** chip turns green ("Splunk · N sent"). Press **Test**
in the controls, then search `index=jarvis sourcetype=jarvis:health`.

Optional settings (environment variables): `JARVIS_HEC_URL` (default `https://127.0.0.1:8088`),
`JARVIS_HEC_INDEX` (default `jarvis`), `JARVIS_HEC_CA` (CA file to verify a remote Splunk).

### If the chip isn't green

| HUD says | meaning | fix |
|---|---|---|
| off - set JARVIS_HEC_TOKEN | no token found | step 4, then restart Jarvis |
| token rejected | wrong/disabled token | copy it again; check the token is *Enabled* |
| index 'jarvis' missing… | index doesn't exist or token can't write to it | steps 1 and 3 (allowed indexes) |
| HEC is disabled in Splunk | global setting off | step 2 |
| offline · N waiting | Splunk not running / port closed | start Splunk; alerts are on disk and will be sent |

## How the sender protects the token

- Read only from `JARVIS_HEC_TOKEN`; never written to settings, logs, the spool file or the HUD
  (tests check this).
- `http://` (cleartext) is refused for any machine other than this one.
- `https://` to another machine always verifies the certificate. To this machine it doesn't:
  the traffic never leaves the laptop, and Splunk's default certificate is self-signed.
- No proxies (a proxy would receive the token) and no redirects (a redirect could send the
  token to another address).
- The spool file is capped at 5 MB; damaged lines are skipped, never crash the sender.

## Searches

All of these go in **Apps → Search & Reporting**.

### All Jarvis alerts

```spl
index=jarvis sourcetype="jarvis:alert"
| table _time severity rule mitre_technique src_ip dest_ip description
| sort - _time
```

### Correlation: confirmed brute force (network + host)

Jarvis sees **connections** to a login port; Windows sees **failed logons** (event 4625). One
alone can be noise. Both from the same IP in the same 15 minutes is a confirmed attack.

```spl
(index=jarvis sourcetype="jarvis:alert" mitre_technique="T1110*")
OR (index=windows EventCode=4625)
| eval src=coalesce(src_ip, Source_Network_Address)
| search src!="-" src!="127.0.0.1" src!="::1"
| bin _time span=15m
| stats count(eval(sourcetype="jarvis:alert")) AS jarvis_alerts
        count(eval(EventCode=4625))            AS failed_logons
        values(service)      AS service
        values(Account_Name) AS accounts
        values(Logon_Type)   AS logon_types
        by _time src
| where jarvis_alerts > 0 AND failed_logons > 0
| eval verdict="CONFIRMED brute force from ".src.": Jarvis saw the attempts on the network and Windows logged ".failed_logons." failed logons"
```

Save as an alert: every 5 minutes, last 20 minutes, trigger when results > 0, throttle 15 minutes
per `src`. Logon Type 3 means network (SMB), 10 means Remote Desktop.

Known gap: `bin` cuts time into fixed 15-minute boxes, so an attack that crosses a box boundary
can be split in two. For a lab that's fine; a production rule would use a sliding window
(`streamstats time_window=15m`).

### Brute force that succeeded (possible compromise)

Failed logons followed by a success from the same IP. This one needs only Windows logs:

```spl
index=windows (EventCode=4625 OR EventCode=4624)
| search Source_Network_Address!="-" Source_Network_Address!="127.0.0.1" Source_Network_Address!="::1"
| bin _time span=30m
| stats count(eval(EventCode=4625)) AS failed
        count(eval(EventCode=4624)) AS succeeded
        values(Account_Name) AS accounts
        by _time Source_Network_Address
| where failed >= 5 AND succeeded > 0
```

### Jarvis went silent (sensor tampering, T1562)

```spl
index=jarvis sourcetype="jarvis:health" earliest=-60m
| stats latest(_time) AS last latest(status) AS status
| where status!="stopping" AND now()-last > 900
| eval minutes_silent=round((now()-last)/60)
```

Alert every 5 minutes (saved as *Jarvis - Sensor went silent (T1562)*). When you close Jarvis
normally, it sends a last heartbeat with `status=stopping`, so this only fires when Jarvis was
running in the last hour and then **stopped without saying goodbye**: killed, crashed, or the
laptop went to sleep. A real SOC investigates every silent sensor, because attackers switch
sensors off first.

### Who attacked most

```spl
index=jarvis sourcetype="jarvis:alert" source="jarvis:guardian"
| stats count AS alerts values(rule) AS rules max(eval(case(severity="high",3,severity="medium",2,true(),1))) AS worst by src_ip
| eval worst=case(worst=3,"high",worst=2,"medium",true(),"low")
| sort - alerts
```

## Notes

- Your Splunk is a 60-day Enterprise trial (from Nov 24). When it becomes Splunk Free, scheduled
  alerts stop firing; the searches still work by hand.
- On this laptop, the brute-force correlation only fires when something on the network attacks
  the laptop itself (SMB or RDP). That's exactly what Ultron will test.
