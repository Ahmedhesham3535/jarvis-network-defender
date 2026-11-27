"""Small, safe parsers for the bits of packet content Jarvis cares about.

Pure Python on raw bytes, so they can be unit-tested without scapy.
Captured traffic is UNTRUSTED input (an attacker can put anything in a packet),
so every parser:
  - never raises: broken or malicious data just returns None
  - validates what it extracts (hostnames must look like hostnames)
  - limits lengths
"""

import re
from typing import Optional, Tuple

_HOSTNAME = re.compile(r"^[A-Za-z0-9._-]{1,253}$")
HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ")


def clean_hostname(name: Optional[str]) -> Optional[str]:
    """Return a lowercase hostname without a trailing dot, or None if it looks wrong."""
    if not name:
        return None
    name = name.strip().rstrip(".").lower()
    return name if _HOSTNAME.match(name) else None


def parse_tls_sni(payload: bytes) -> Optional[str]:
    """Find the website name (SNI) in a TLS ClientHello - the first message of HTTPS.

    Even though HTTPS is encrypted, the client normally sends the site name in
    clear text at the start so the server knows which certificate to use.
    That's why network defenders can still see *which* sites were visited.

    ClientHello layout (simplified):
      record header (5) | handshake type 0x01 (1) + length (3) | version (2) | random (32)
      | session id | cipher suites | compression | extensions (type 0x0000 = server_name)
    """
    try:
        if len(payload) < 43 or payload[0] != 0x16 or payload[1] != 0x03:
            return None                       # not a TLS handshake record
        pos = 5
        if payload[pos] != 0x01:
            return None                       # not a ClientHello
        pos += 4 + 2 + 32                     # handshake header + version + random
        pos += 1 + payload[pos]               # session id
        pos += 2 + int.from_bytes(payload[pos:pos + 2], "big")   # cipher suites
        pos += 1 + payload[pos]               # compression methods
        ext_end = min(pos + 2 + int.from_bytes(payload[pos:pos + 2], "big"), len(payload))
        pos += 2
        while pos + 4 <= ext_end:
            ext_type = int.from_bytes(payload[pos:pos + 2], "big")
            ext_len = int.from_bytes(payload[pos + 2:pos + 4], "big")
            pos += 4
            if ext_type == 0x0000:            # server_name extension
                name_type = payload[pos + 2]
                name_len = int.from_bytes(payload[pos + 3:pos + 5], "big")
                if name_type != 0:
                    return None
                name = payload[pos + 5:pos + 5 + name_len].decode("ascii", errors="ignore")
                return clean_hostname(name)
            pos += ext_len
    except (IndexError, ValueError):
        return None
    return None


def parse_http_request(payload: bytes) -> Optional[Tuple[str, str]]:
    """For an unencrypted HTTP request, return (host, "METHOD /path"), else None."""
    if not payload.startswith(HTTP_METHODS):
        return None
    try:
        head = payload[:4096].split(b"\r\n\r\n", 1)[0].decode("latin-1")
    except Exception:
        return None
    lines = head.split("\r\n")
    parts = lines[0].split(" ")
    request = " ".join(parts[:2])[:200] if len(parts) >= 2 else lines[0][:200]
    host = None
    for line in lines[1:]:
        if line.lower().startswith("host:"):
            host = clean_hostname(line[5:].strip().split(":")[0])
            break
    return (host or "unknown host", request)
