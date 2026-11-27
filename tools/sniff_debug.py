"""Guardian diagnostic: what does the Wi-Fi card actually see during an attack?

Run debug_guardian.bat, start the scan from your phone/Kali within 60 seconds,
and read the summary. Everything is printed live and saved to output/sniff_debug.log.

It captures WITHOUT Guardian's filter, so it also tells us whether the filter is the problem,
and it replays every packet through Guardian's real LiveDetector to show whether a rule fires.
"""

import os
import sys
import time
from collections import Counter, defaultdict

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE)
LOG = os.path.join(BASE, "output", "sniff_debug.log")
SECONDS = int(sys.argv[1]) if len(sys.argv) > 1 else 60


def main():
    os.makedirs(os.path.dirname(LOG), exist_ok=True)
    log_file = open(LOG, "w", encoding="utf-8")

    def out(text=""):
        print(text, flush=True)
        log_file.write(text + "\n")
        log_file.flush()

    from scapy.all import ARP, IP, IPv6, TCP, UDP, sniff
    from jarvis.guardian import BPF_FILTER, LiveDetector
    from jarvis.inventory import Inventory
    from jarvis.netinfo import local_network
    from jarvis.reader import to_event

    net = local_network()
    out(f"=== Guardian diagnostic {time.strftime('%Y-%m-%d %H:%M:%S')} ===")
    out(f"Adapter: {net['iface_name']}   this laptop: {net['ip']}   router: {net['gateway']}   network: {net['cidr']}")
    out(f"Capturing ALL packets for {SECONDS} s. START THE SCAN NOW (target {net['ip']}).\n")

    inv = Inventory(os.path.join(BASE, "output", "devices.json"))
    detector = LiveDetector(inv, net)
    counts = Counter()
    syn_ports = defaultdict(set)          # (src, dst) -> ports
    other_tcp_to_me = Counter()           # src -> packets to me that are not a plain SYN
    first_syn_time = {}
    arp_targets = defaultdict(set)        # asker MAC -> IPs it asked "who has?" for
    fired = []

    def handle(pkt):
        counts["total"] += 1
        if ARP in pkt:
            counts["arp"] += 1
            arp = pkt[ARP]
            if int(arp.op) == 1:
                arp_targets[arp.hwsrc].add(arp.pdst)
            for alert in detector.feed_arp(float(pkt.time), arp.psrc, arp.hwsrc, op=int(arp.op), target=arp.pdst):
                fired.append(alert)
                out(f"\n  >>> RULE FIRED: [{alert['severity'].upper()}] {alert['rule']} <<<\n")
            return
        if IPv6 in pkt and IP not in pkt:
            counts["ipv6"] += 1
            if TCP in pkt and pkt[IPv6].dst != net["ip"]:
                counts["ipv6_tcp"] += 1
            return
        if UDP in pkt:
            counts["udp"] += 1
            return
        if TCP not in pkt or IP not in pkt:
            counts["other"] += 1
            return
        counts["tcp"] += 1
        ev = to_event(pkt)
        if ev.is_syn:
            counts["syn"] += 1
            key = (ev.src, ev.dst)
            if key not in first_syn_time:
                first_syn_time[key] = time.time()
            if ev.dport not in syn_ports[key] and ev.dst == net["ip"]:
                out(f"  SYN {ev.src:>15} -> {ev.dst}:{ev.dport}")
            syn_ports[key].add(ev.dport)
            for alert in detector.feed_event(ev):
                fired.append(alert)
                out(f"\n  >>> RULE FIRED: [{alert['severity'].upper()}] {alert['rule']} "
                    f"({alert.get('distinct_ports')} ports) <<<\n")
        elif ev.dst == net["ip"] and ev.src != net["ip"]:
            other_tcp_to_me[(ev.src, ev.flags)] += 1

    sniff(iface=net["iface"], prn=handle, store=False, timeout=SECONDS)

    out("\n=== SUMMARY ===")
    out(f"Packets: {dict(counts)}")
    to_me = {k: v for k, v in syn_ports.items() if k[1] == net["ip"]}
    if to_me:
        out("Connection attempts (SYN) TO this laptop:")
        for (src, dst), ports in sorted(to_me.items(), key=lambda x: -len(x[1])):
            out(f"  from {src}: {len(ports)} different ports  e.g. {sorted(ports)[:20]}")
    else:
        out("Connection attempts (SYN) TO this laptop: NONE seen.")
    if other_tcp_to_me:
        out("Other TCP packets to this laptop (src, flags): "
            + ", ".join(f"{s} {f} x{n}" for (s, f), n in other_tcp_to_me.most_common(10)))
    busy = sorted(arp_targets.items(), key=lambda x: -len(x[1]))[:5]
    if busy:
        out("ARP 'who has?' requests by device (distinct IPs asked for):")
        for mac, ips in busy:
            out(f"  {mac}: {len(ips)}")
    out(f"Rules fired: {len(fired)}" + (": " + ", ".join(a["rule"] for a in fired) if fired else ""))
    out(f"Guardian's filter: {BPF_FILTER}")
    out("\nHow to read this:")
    out(" - SYNs from the phone with >= 20 ports but no rule fired -> detector bug.")
    out(" - SYNs from the phone with < 20 ports -> the scan was too small/slow for the threshold.")
    out(" - NO SYNs from the phone at all -> the scan never reached this laptop's Wi-Fi card")
    out("   (wrong target IP, phone on mobile data / guest Wi-Fi, or the router isolates Wi-Fi clients).")
    log_file.close()


if __name__ == "__main__":
    main()
