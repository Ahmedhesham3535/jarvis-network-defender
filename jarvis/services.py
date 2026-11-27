"""Well-known ports -> service names, and local vs internet IP checks."""

import ipaddress
from typing import Optional

SERVICES = {
    ("TCP", 20): "FTP data", ("TCP", 21): "FTP", ("TCP", 22): "SSH", ("TCP", 23): "Telnet",
    ("TCP", 25): "SMTP (email)", ("TCP", 53): "DNS", ("UDP", 53): "DNS",
    ("UDP", 67): "DHCP", ("UDP", 68): "DHCP", ("TCP", 80): "HTTP (unencrypted web)",
    ("TCP", 110): "POP3 (email)", ("UDP", 123): "NTP (time sync)",
    ("UDP", 137): "NetBIOS", ("UDP", 138): "NetBIOS", ("TCP", 139): "NetBIOS",
    ("TCP", 143): "IMAP (email)", ("UDP", 161): "SNMP", ("TCP", 389): "LDAP",
    ("TCP", 443): "HTTPS (encrypted web)", ("UDP", 443): "QUIC / HTTP3 (encrypted web)",
    ("TCP", 445): "SMB (file sharing)", ("TCP", 465): "SMTPS (email)", ("TCP", 587): "SMTP (email)",
    ("TCP", 853): "DNS over TLS", ("TCP", 993): "IMAPS (email)", ("TCP", 995): "POP3S (email)",
    ("UDP", 1900): "SSDP (device discovery)", ("TCP", 3306): "MySQL", ("TCP", 3389): "RDP (remote desktop)",
    ("UDP", 3478): "STUN (calls/video)", ("TCP", 5228): "Google services",
    ("UDP", 5353): "mDNS (local discovery)", ("UDP", 5355): "LLMNR (local name lookup)",
    ("TCP", 5900): "VNC (remote desktop)", ("TCP", 8080): "HTTP alt", ("TCP", 8000): "HTTP alt (e.g. Splunk)",
    ("TCP", 8089): "Splunk management",
}

# Protocols that send data (sometimes passwords) without encryption.
CLEARTEXT_PORTS = {("TCP", 21): "FTP", ("TCP", 23): "Telnet", ("TCP", 80): "HTTP", ("TCP", 110): "POP3",
                   ("TCP", 143): "IMAP"}


def service_port(proto: str, sport: Optional[int], dport: Optional[int]) -> Optional[int]:
    """Guess which side of a connection is the *service* port (e.g. 443, not 51234)."""
    if sport is None or dport is None:
        return None
    if (proto, dport) in SERVICES:
        return dport
    if (proto, sport) in SERVICES:
        return sport
    return min(sport, dport)


def service_name(proto: str, port: Optional[int]) -> str:
    if port is None:
        return proto
    return SERVICES.get((proto, port), f"{proto} port {port}")


def is_local(ip: Optional[str]) -> bool:
    """True for addresses that stay inside your own network (private, link-local, multicast...)."""
    if not ip:
        return True
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return addr.is_private or addr.is_link_local or addr.is_multicast or addr.is_loopback \
        or addr.is_reserved or addr.is_unspecified
