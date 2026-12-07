"""UDP checks for two services where one question finds a real problem: SNMP and DNS.
UDP has no handshake, so "no answer" does not prove the port is closed; we only report answers."""

import socket
import struct

from .models import Finding, Port

# SNMPv1 GetRequest, community "public", OID 1.3.6.1.2.1.1.1.0 (sysDescr), in ASN.1 BER bytes.
SNMP_GET_SYSDESCR = bytes.fromhex(
    "3026"                    # SEQUENCE, 38 bytes
    "020100"                  # version: 0 (SNMPv1)
    "04067075626c6963"        # community: "public"
    "a019"                    # GetRequest PDU, 25 bytes
    "020101" "020100" "020100"  # request id 1, error 0, error index 0
    "300e" "300c"             # variable list > variable
    "06082b06010201010100"    # OID 1.3.6.1.2.1.1.1.0
    "0500"                    # value: NULL (we ask for it)
)
SYSDESCR_OID = bytes.fromhex("2b06010201010100")


def parse_snmp_response(data: bytes) -> str | None:
    """Return the sysDescr text from an SNMP answer, or None."""
    i = data.find(SYSDESCR_OID)
    if i < 0:
        return None
    rest = data[i + len(SYSDESCR_OID):]
    if len(rest) < 2 or rest[0] != 0x04:  # 0x04 = OCTET STRING
        return None
    length, start = rest[1], 2
    if length & 0x80:  # long form: the low bits say how many length bytes follow
        count = length & 0x7F
        length, start = int.from_bytes(rest[2:2 + count], "big"), 2 + count
    return rest[start:start + length].decode("latin-1")


def build_dns_query(name: str = "example.com", txid: int = 0x1234) -> bytes:
    header = struct.pack(">HHHHHH", txid, 0x0100, 1, 0, 0, 0)  # flags 0x0100 = recursion desired
    qname = b"".join(bytes([len(part)]) + part.encode() for part in name.split(".")) + b"\x00"
    return header + qname + struct.pack(">HH", 1, 1)  # type A, class IN


def parse_dns_recursion(data: bytes, txid: int) -> bool:
    """True if this is our answer, recursion is available (RA) and the server did not refuse us.
    No answer is needed: in an offline lab a recursive server says SERVFAIL. Nmap's dns-recursion does the same."""
    if len(data) < 12:
        return False
    rid, flags = struct.unpack(">HH", data[:4])
    refused = (flags & 0x000F) == 5
    return rid == txid and bool(flags & 0x8000) and bool(flags & 0x0080) and not refused


def _ask(ip: str, port: int, payload: bytes, timeout: float) -> bytes | None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        try:
            sock.sendto(payload, (ip, port))
            return sock.recvfrom(4096)[0]
        except OSError:  # timeout, or ICMP "port unreachable" (Windows reports it as a reset)
            return None


def scan_udp(ip: str, timeout: float) -> tuple[list[Port], list[Finding]]:
    ports, findings = [], []

    reply = _ask(ip, 161, SNMP_GET_SYSDESCR, timeout)
    if reply:
        descr = parse_snmp_response(reply)
        ports.append(Port(161, "udp", "open", "snmp", banner=descr or ""))
        if descr is not None:
            findings.append(Finding(ip, 161, "snmp-public", "High", "SNMP answers to community 'public'",
                                    f"The default community string works. The host said: {descr[:100]}. "
                                    "Attackers can read system details, users, processes and network setup.",
                                    "Change the community string to a long secret, or use SNMPv3. Block UDP 161 from untrusted networks."))

    reply = _ask(ip, 53, build_dns_query(), timeout)
    if reply:
        ports.append(Port(53, "udp", "open", "dns"))
        if parse_dns_recursion(reply, 0x1234):
            findings.append(Finding(ip, 53, "dns-recursion", "Medium", "DNS server answers recursive queries",
                                    "An open resolver can be used in DNS amplification attacks and for cache poisoning.",
                                    "Allow recursion only for your own clients (BIND: allow-recursion { trusted; };)."))
    return ports, findings
