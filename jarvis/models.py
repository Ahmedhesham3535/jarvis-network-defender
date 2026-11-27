"""The data shape Jarvis works with.

Scapy packets are big, complicated objects. Jarvis turns each packet into a small,
simple PacketEvent with only the fields the analysis needs. This has two benefits:
  1. Detection rules and reports don't depend on scapy at all, so they are easy to test.
  2. Later, Jarvis can build the same PacketEvents from other sources
     (live capture, Zeek logs...) and everything keeps working unchanged.
"""

from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class PacketEvent:
    ts: float                         # when the packet was seen (Unix timestamp, seconds)
    src: Optional[str]                # source IP address (None for non-IP packets like ARP)
    dst: Optional[str]                # destination IP address
    proto: str                        # "TCP", "UDP", "ICMP", "Other IP" or "Non-IP"
    sport: Optional[int] = None       # source port (TCP/UDP only)
    dport: Optional[int] = None       # destination port (TCP/UDP only)
    flags: Optional[str] = None       # TCP flags as letters, e.g. "S" = SYN, "SA" = SYN-ACK
    length: int = 0                   # packet size in bytes
    dns_query: Optional[str] = None   # domain asked for in a DNS query, e.g. "google.com"
    tls_sni: Optional[str] = None     # website name sent at the start of an HTTPS connection
    http_host: Optional[str] = None   # website of an UNENCRYPTED HTTP request
    http_request: Optional[str] = None  # e.g. "GET /login" (cleartext HTTP only)

    @property
    def is_syn(self) -> bool:
        """True for a TCP connection *attempt*: SYN set, ACK not set.

        Port scanners send lots of these: "is this port open?"
        A normal SYN-ACK reply (flags "SA") is NOT counted.
        """
        return (
            self.proto == "TCP"
            and self.flags is not None
            and "S" in self.flags
            and "A" not in self.flags
        )
