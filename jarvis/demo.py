"""Create fake capture files for safe testing - no real scanning needed.

Lab addresses used (VirtualBox/VMware host-only style):
    192.168.56.1   -> your laptop (normal browsing)
    192.168.56.20  -> the "victim" server (Windows 7 in the future lab)
    192.168.56.66  -> the "attacker" (Kali, later Ultron)
"""

import os
import random

LAPTOP = "192.168.56.1"
SERVER = "192.168.56.20"
ATTACKER = "192.168.56.66"
OPEN_PORTS = {22, 80, 135, 139, 445, 3389}


def build_client_hello(hostname: str) -> bytes:
    """A minimal TLS ClientHello carrying the site name (SNI), like a browser sends."""
    name = hostname.encode()
    sni_entry = b"\x00" + len(name).to_bytes(2, "big") + name
    sni_list = len(sni_entry).to_bytes(2, "big") + sni_entry
    extensions = b"\x00\x00" + len(sni_list).to_bytes(2, "big") + sni_list
    body = (b"\x03\x03" + os.urandom(32) + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00"
            + len(extensions).to_bytes(2, "big") + extensions)
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake


# (site, its public IP, port) - what the demo "user" browses
SITES = [("github.com", "140.82.121.4", 443), ("www.google.com", "142.250.185.68", 443),
         ("tryhackme.com", "104.22.54.228", 443), ("neverssl.com", "34.223.124.45", 80),
         ("www.splunk.com", "23.60.200.13", 443)]


def _normal_traffic(start: float):
    """DNS lookups and web connections - what a quiet network looks like."""
    from scapy.all import Ether, IP, UDP, TCP, DNS, DNSQR, ARP, Raw

    packets = [Ether() / ARP(psrc=LAPTOP, pdst=SERVER)]
    t = start
    for i, (site, ip, port) in enumerate(SITES):
        sport = 50000 + i
        if port == 443:
            content = Raw(load=build_client_hello(site))
        else:
            content = Raw(load=f"GET /login HTTP/1.1\r\nHost: {site}\r\nUser-Agent: Demo\r\n\r\n".encode())
        packets += [
            Ether() / IP(src=LAPTOP, dst="8.8.8.8") / UDP(sport=53000 + i, dport=53) / DNS(rd=1, qd=DNSQR(qname=site)),
            Ether() / IP(src="8.8.8.8", dst=LAPTOP) / UDP(sport=53, dport=53000 + i) / DNS(qr=1, qd=DNSQR(qname=site)),
            Ether() / IP(src=LAPTOP, dst=ip) / TCP(sport=sport, dport=port, flags="S"),
            Ether() / IP(src=ip, dst=LAPTOP) / TCP(sport=port, dport=sport, flags="SA"),
            Ether() / IP(src=LAPTOP, dst=ip) / TCP(sport=sport, dport=port, flags="A"),
            Ether() / IP(src=LAPTOP, dst=ip) / TCP(sport=sport, dport=port, flags="PA") / content,
            Ether() / IP(src=ip, dst=LAPTOP) / TCP(sport=port, dport=sport, flags="PA") / Raw(load=b"x" * 1200),
        ]
    for pkt in packets:
        t += random.uniform(0.05, 0.6)
        pkt.time = t
    return packets, t


def _port_scan(start: float, first_port: int = 1, last_port: int = 300):
    """A fast SYN scan like `nmap -sS`: one SYN per port, the target answers each one."""
    from scapy.all import Ether, IP, TCP

    packets = []
    t = start
    for port in range(first_port, last_port + 1):
        t += 0.004
        probe = Ether() / IP(src=ATTACKER, dst=SERVER) / TCP(sport=61000, dport=port, flags="S")
        probe.time = t
        # Open ports reply SYN-ACK, closed ports reply RST-ACK.
        reply_flags = "SA" if port in OPEN_PORTS else "RA"
        reply = Ether() / IP(src=SERVER, dst=ATTACKER) / TCP(sport=port, dport=61000, flags=reply_flags)
        reply.time = t + 0.001
        packets += [probe, reply]
    return packets, t


def _brute_force(start: float, attempts: int = 60):
    """An SSH password attack like `hydra -l admin -P passwords.txt ssh://target`:
    a new TCP connection for every guess, all to port 22, a few per second."""
    from scapy.all import Ether, IP, TCP, Raw

    packets = []
    t = start
    for i in range(attempts):
        sport = 41000 + i
        t += 0.15
        conn = [
            Ether() / IP(src=ATTACKER, dst=SERVER) / TCP(sport=sport, dport=22, flags="S"),
            Ether() / IP(src=SERVER, dst=ATTACKER) / TCP(sport=22, dport=sport, flags="SA"),
            Ether() / IP(src=ATTACKER, dst=SERVER) / TCP(sport=sport, dport=22, flags="A"),
            Ether() / IP(src=SERVER, dst=ATTACKER) / TCP(sport=22, dport=sport, flags="PA")
            / Raw(load=b"SSH-2.0-OpenSSH_9.6\r\n"),
            Ether() / IP(src=ATTACKER, dst=SERVER) / TCP(sport=sport, dport=22, flags="PA")
            / Raw(load=b"SSH-2.0-libssh_0.10.6\r\n"),
            Ether() / IP(src=SERVER, dst=ATTACKER) / TCP(sport=22, dport=sport, flags="FA"),
        ]
        for j, pkt in enumerate(conn):
            pkt.time = t + j * 0.01
        packets += conn
    return packets, t


def make_demo_captures(out_dir: str) -> list:
    """Write demo_clean.pcap (no attack), demo_port_scan.pcap (a scan) and
    demo_bruteforce.pcap (an SSH password attack)."""
    from scapy.all import wrpcap

    os.makedirs(out_dir, exist_ok=True)
    start = 1_764_000_000.0  # a fixed date so results are repeatable

    clean, _ = _normal_traffic(start)
    clean_path = os.path.join(out_dir, "demo_clean.pcap")
    wrpcap(clean_path, clean)

    normal, t = _normal_traffic(start)
    scan, t = _port_scan(t + 2)
    after, _ = _normal_traffic(t + 2)
    scan_path = os.path.join(out_dir, "demo_port_scan.pcap")
    wrpcap(scan_path, normal + scan + after)

    normal, t = _normal_traffic(start)
    brute, t = _brute_force(t + 2)
    after, _ = _normal_traffic(t + 2)
    brute_path = os.path.join(out_dir, "demo_bruteforce.pcap")
    wrpcap(brute_path, normal + brute + after)

    return [clean_path, scan_path, brute_path]
