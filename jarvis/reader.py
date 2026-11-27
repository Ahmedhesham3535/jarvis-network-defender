"""Read capture files and turn every packet into a PacketEvent.

This is the ONLY file that talks to scapy. Everything after this works on
simple PacketEvent objects.
"""

from typing import Iterator

from .models import PacketEvent
from .parsers import clean_hostname, parse_http_request, parse_tls_sni


def read_capture(path: str) -> Iterator[PacketEvent]:
    """Yield one PacketEvent per packet in a .pcap or .pcapng file.

    PcapReader streams the file packet by packet instead of loading it all into
    memory at once, so big captures don't fill your RAM.
    """
    # Imported here so the rest of Jarvis (and the tests) work even without scapy.
    from scapy.all import PcapReader

    with PcapReader(path) as packets:
        for pkt in packets:
            yield to_event(pkt)


_LAYERS = None


def _layers():
    global _LAYERS
    if _LAYERS is None:
        from scapy.all import IP, IPv6, TCP, UDP, ICMP
        from scapy.layers.dns import DNS, DNSQR
        _LAYERS = (IP, IPv6, TCP, UDP, ICMP, DNS, DNSQR)
    return _LAYERS


def to_event(pkt) -> PacketEvent:
    """Turn one scapy packet into a PacketEvent (used for files AND live traffic)."""
    IP, IPv6, TCP, UDP, ICMP, DNS, DNSQR = _layers()
    ts = float(pkt.time)
    length = len(pkt)

    # Which IP layer does this packet have? (IPv4, IPv6 or none)
    if IP in pkt:
        ip = pkt[IP]
    elif IPv6 in pkt:
        ip = pkt[IPv6]
    else:
        # No IP layer: ARP, raw Ethernet frames, etc.
        return PacketEvent(ts=ts, src=None, dst=None, proto="Non-IP", length=length)

    # DNS query? ("what is the IP of google.com?") - qr == 0 means question
    dns_query = None
    try:
        if pkt.haslayer(DNSQR) and pkt[DNS].qr == 0:
            dns_query = clean_hostname(pkt[DNSQR].qname.decode("ascii", errors="ignore"))
    except Exception:
        dns_query = None

    if TCP in pkt:
        tcp = pkt[TCP]
        payload = bytes(tcp.payload)
        sni = parse_tls_sni(payload) if payload else None
        http = parse_http_request(payload) if payload else None
        return PacketEvent(
            ts=ts, src=ip.src, dst=ip.dst, proto="TCP",
            sport=int(tcp.sport), dport=int(tcp.dport),
            flags=str(tcp.flags),  # scapy gives flags like "S", "SA", "PA"
            length=length, dns_query=dns_query, tls_sni=sni,
            http_host=http[0] if http else None,
            http_request=http[1] if http else None,
        )
    if UDP in pkt:
        udp = pkt[UDP]
        return PacketEvent(ts=ts, src=ip.src, dst=ip.dst, proto="UDP",
                           sport=int(udp.sport), dport=int(udp.dport), length=length, dns_query=dns_query)
    if ICMP in pkt:
        return PacketEvent(ts=ts, src=ip.src, dst=ip.dst, proto="ICMP", length=length)
    return PacketEvent(ts=ts, src=ip.src, dst=ip.dst, proto="Other IP", length=length)
