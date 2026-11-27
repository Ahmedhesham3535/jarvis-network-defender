"""Write the analysis as a self-contained HTML security report.

SECURITY NOTE: domain names, HTTP paths and other values come from captured
traffic, which an attacker controls. Every value is passed through html.escape()
before it goes into the page, otherwise a malicious packet could inject script
into your own report (cross-site scripting). The page also has a Content
Security Policy that blocks all scripts and outside resources.
"""

import html
import os
from datetime import datetime
from typing import Dict, Iterable, List

from .domains import is_safe_over_http, lookup
from .services import is_local

STATUS_COLORS = {"GREEN": "#3DDC84", "AMBER": "#FFA940", "RED": "#FF4D4F"}
SEVERITY_COLORS = {"high": "#FF4D4F", "medium": "#FFA940", "low": "#FADB14"}
NOTE_COLORS = {"warning": "#FFA940", "info": "#00D1FF"}


def e(value) -> str:
    """Escape anything for safe use inside HTML."""
    return html.escape(str(value), quote=True)


def _table(headers: List[str], rows: Iterable[Iterable], empty: str = "None seen") -> str:
    rows = list(rows)
    if not rows:
        return f'<p class="muted">{e(empty)}</p>'
    head = "".join(f"<th>{e(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{e(c)}</td>" for c in row) + "</tr>" for row in rows)
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def _intel_rows(items):
    """(domain, count) -> (domain, owner, what it is, count) using Jarvis's domain notes."""
    for domain, count in items:
        info = lookup(domain)
        yield (domain, info["owner"] if info else "?",
               info["purpose"] if info else "Not in Jarvis's notes - worth a look", count)


def _where(ip: str) -> str:
    return "local" if is_local(ip) else "internet"


def render_html(result: Dict) -> str:
    s = result["summary"]
    status = result["status"]
    generated = datetime.now().strftime("%Y-%m-%d %H:%M")

    alerts_html = "".join(
        f'<div class="card" style="border-color:{SEVERITY_COLORS.get(a["severity"], "#00D1FF")}">'
        f'<h3 style="color:{SEVERITY_COLORS.get(a["severity"], "#00D1FF")}">[{e(a["severity"].upper())}] '
        f'{e(a["rule"])} &middot; {e(a["mitre_technique"])} {e(a["mitre_name"])}</h3>'
        f'<p class="mono">{e(a["src_ip"])} &rarr; {e(a["dest_ip"])} &nbsp; {e(a["time"])}</p>'
        f'<p>{e(a["description"])}</p><p class="muted">Next step: {e(a["recommendation"])}</p></div>'
        for a in result["alerts"]
    ) or '<p class="ok">&#10003; No attacks detected.</p>'

    notes_html = "".join(
        f'<div class="card" style="border-color:{NOTE_COLORS[n["level"]]}">'
        f'<h3 style="color:{NOTE_COLORS[n["level"]]}">{e(n["title"])}</h3>'
        f'<p>{e(n["detail"])}</p><p class="muted">Advice: {e(n["advice"])}</p></div>'
        for n in result["observations"]
    ) or '<p class="muted">Nothing notable.</p>'

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Jarvis Security Report - {e(generated)}</title>
<style>
 body {{ background:#070B10; color:#D6E4F0; font-family:'Segoe UI',Arial,sans-serif; margin:0; padding:32px 48px; }}
 h1 {{ color:#00D1FF; letter-spacing:8px; margin:0; }} h2 {{ color:#00D1FF; font-size:16px; letter-spacing:2px;
 border-bottom:1px solid #1C2A3A; padding-bottom:6px; margin-top:36px; }} h3 {{ margin:0 0 6px; font-size:15px; }}
 .muted {{ color:#6B7C8F; }} .ok {{ color:#3DDC84; }} .mono {{ font-family:Consolas,monospace; }}
 .status {{ display:inline-block; padding:6px 16px; border-radius:6px; font-weight:bold; color:#070B10;
 background:{STATUS_COLORS[status]}; }}
 .tiles {{ display:flex; gap:12px; flex-wrap:wrap; margin-top:12px; }}
 .tile {{ background:#0E151E; border-radius:10px; padding:14px 22px; min-width:120px; }}
 .tile b {{ display:block; font-size:26px; }} .tile span {{ color:#6B7C8F; font-size:12px; letter-spacing:1px; }}
 .card {{ background:#0E151E; border-left:4px solid; border-radius:8px; padding:12px 16px; margin:10px 0; }}
 .briefing {{ background:#0E151E; border-radius:10px; padding:16px 20px; line-height:1.6; }}
 table {{ border-collapse:collapse; width:100%; margin-top:8px; font-size:14px; }}
 th {{ text-align:left; color:#6B7C8F; font-weight:normal; border-bottom:1px solid #1C2A3A; padding:6px 8px; }}
 td {{ padding:6px 8px; border-bottom:1px solid #121C27; font-family:Consolas,monospace; }}
 .grid {{ display:grid; grid-template-columns:1fr 1fr; gap:28px; }}
</style></head><body>
<h1>JARVIS</h1>
<p class="muted">Network Security Report &middot; generated {e(generated)} &middot; capture: {e(os.path.basename(result["source_file"]))}</p>
<p><span class="status">STATUS: {e(status)}</span></p>

<h2>BRIEFING</h2>
<div class="briefing">{e(result["briefing"])}</div>

<div class="tiles">
 <div class="tile"><b>{s["packets"]:,}</b><span>PACKETS</span></div>
 <div class="tile"><b>{e(s["duration_seconds"])} s</b><span>DURATION</span></div>
 <div class="tile"><b>{s["unique_ips"]}</b><span>UNIQUE IPS</span></div>
 <div class="tile"><b>{s["external_ips"]}</b><span>INTERNET IPS</span></div>
 <div class="tile"><b>{len(result["alerts"])}</b><span>ALERTS</span></div>
</div>

<h2>THREAT ALERTS</h2>{alerts_html}
<h2>OBSERVATIONS</h2>{notes_html}

<div class="grid"><div>
<h2>TOP TALKERS</h2>{_table(["IP", "Where", "Packets"], ((ip, _where(ip), f"{c:,}") for ip, c in s["top_talkers"]))}
<h2>SERVICES USED</h2>{_table(["Service", "Packets"], ((name, f"{c:,}") for name, c in s["services"]))}
<h2>PROTOCOLS</h2>{_table(["Protocol", "Packets"], ((p, f"{c:,}") for p, c in s["protocols"].items()))}
</div><div>
<h2>UNENCRYPTED HTTP</h2>{_table(["Host", "Request", "Safe by design?"],
        ((h, r, "yes" if is_safe_over_http(h) else "NO - readable") for h, r in s["http_requests"]), "None - good")}
</div></div>

<h2>WEBSITES (HTTPS)</h2>
{_table(["Site", "Owner", "What it is", "Connections"], _intel_rows(s["https_sites"]),
        "No HTTPS site names seen (QUIC or encrypted hello)")}
<h2>DNS LOOKUPS</h2>
{_table(["Domain", "Owner", "What it is", "Queries"], _intel_rows(s["dns_domains"]), "No DNS queries in this capture")}

<h2>CONVERSATIONS (by data volume)</h2>
{_table(["Between", "And", "Protocol", "Service", "Packets", "Bytes"],
        ((c["a"], c["b"], c["proto"], c["service"], f'{c["packets"]:,}', f'{c["bytes"]:,}') for c in s["conversations"]))}

<p class="muted" style="margin-top:40px">Generated locally by Jarvis. Nothing in this report left your computer.</p>
</body></html>"""


def write_html_report(result: Dict, output_dir: str = "output") -> str:
    folder = os.path.join(output_dir, "reports")
    os.makedirs(folder, exist_ok=True)
    path = os.path.join(folder, datetime.now().strftime("report_%Y-%m-%d_%H-%M-%S.html"))
    with open(path, "w", encoding="utf-8") as f:
        f.write(render_html(result))
    return path
