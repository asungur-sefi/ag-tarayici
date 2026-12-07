"""Ask a few services for their version in their own protocol.
Their banner is empty or has no version, because they wait for the client to speak first."""

import re
import socket
import struct
import time

from .banner import TLS_PORTS
from .checks import http_get
from .models import Port

IRC_WAIT = 40.0  # UnrealIRCd answers only after its reverse DNS lookup times out (~30 s in a lab without DNS)
THROTTLE_WAIT = 61.0  # UnrealIRCd allows 3 connections per 60 s from one IP; port scan + banner use them up

# DNS question "version.bind", type TXT (16), class CHAOS (3): BIND answers with its version
DNS_VERSION_QUERY = (struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
                     + b"\x07version\x04bind\x00" + struct.pack(">HH", 16, 3))


def _smb(command: int, words: bytes, data: bytes) -> bytes:
    """One SMBv1 message: NetBIOS length, 32-byte header, parameter words, data bytes."""
    header = (b"\xffSMB" + bytes([command]) + b"\x00" * 4 + b"\x18" + struct.pack("<H", 0x4001)  # no Unicode
              + b"\x00" * 12 + struct.pack("<HHHH", 0, 0x2f4b, 0, 1))
    body = bytes([len(words) // 2]) + words + struct.pack("<H", len(data)) + data
    return struct.pack(">I", len(header) + len(body)) + header + body


SMB_NEGOTIATE = _smb(0x72, b"", b"\x02NT LM 0.12\x00")
# Anonymous Session Setup: the answer carries the server's NativeOS and NativeLanMan, e.g. "Samba 3.0.20-Debian"
SMB_SESSION_SETUP = _smb(0x73, struct.pack("<BBHHHHIHHII", 0xff, 0, 0, 0xffff, 2, 0, 0, 0, 0, 0, 0),
                         b"\x00\x00Unix\x00agtarayici\x00")


def probe_dns(ip: str, port: int, timeout: float) -> tuple[str, str] | None:
    with socket.create_connection((ip, port), timeout=timeout) as s:
        s.sendall(struct.pack(">H", len(DNS_VERSION_QUERY)) + DNS_VERSION_QUERY)  # DNS over TCP: 2-byte length first
        data = s.recv(2048)
    answer = data[2 + len(DNS_VERSION_QUERY):]  # skip the length, header and our question
    # answer record: type TXT, class CHAOS, TTL (4), data length (2), text length (1), text
    m = re.search(rb"\x00\x10\x00\x03.{6}(.)", answer, re.DOTALL)
    if not m:
        return None
    text = answer[m.end():m.end() + m.group(1)[0]].decode("latin-1")
    v = re.match(r"\d+\.\d+[\w.-]*", text)  # admins often hide it: "none", "unknown"
    return ("ISC BIND", v.group()) if v else None


def probe_smb(ip: str, port: int, timeout: float) -> tuple[str, str] | None:
    # shortcut: Samba only; Windows 2003 and older also name themselves here, newer Windows refuse SMBv1.
    with socket.create_connection((ip, port), timeout=timeout) as s:
        s.sendall(SMB_NEGOTIATE)
        s.recv(4096)
        s.sendall(SMB_SESSION_SETUP)
        data = s.recv(4096).decode("latin-1")  # we asked without Unicode: strings end with \x00
    m = re.search(r"Samba ([\d.]+[\w.-]*)", data)
    return ("Samba", m.group(1)) if m else None


def probe_tomcat(ip: str, port: int, timeout: float) -> tuple[str, str] | None:
    page = http_get(ip, port, "/agtarayici-404", timeout, tls=port in TLS_PORTS)  # Tomcat's 404 page names it
    m = re.search(r"Apache Tomcat/([\d.]+)", page[2]) if page else None
    return ("Apache Tomcat", m.group(1)) if m else None


def _irc_welcome(ip: str, port: int, timeout: float) -> bytes:
    """Log in with a nickname and return what the server said, up to its welcome message (002)."""
    data, end = b"", time.monotonic() + IRC_WAIT
    with socket.create_connection((ip, port), timeout=timeout) as s:
        try:
            data = s.recv(4096)  # a throttled server says "ERROR :Closing Link" at once
        except socket.timeout:
            pass
        if data.startswith(b"ERROR"):
            return data
        # the port in the nickname: 6667 and 6697 are often the same server, and nicknames must differ
        s.sendall(b"NICK agt%d\r\nUSER agt 0 * :agtarayici\r\n" % port)
        while b" 002 " not in data and time.monotonic() < end:
            try:
                chunk = s.recv(4096)
            except socket.timeout:
                continue  # still waiting for the server's DNS lookup
            if not chunk:
                break
            data += chunk
        try:
            s.sendall(b"QUIT\r\n")
        except OSError:
            pass
    return data


def probe_irc(ip: str, port: int, timeout: float) -> tuple[str, str] | None:
    """The welcome message (002) says "running version Unreal3.2.8.1"."""
    data = _irc_welcome(ip, port, timeout)
    if data.startswith(b"ERROR"):  # throttled: our scan used up its connections, wait for a new window
        time.sleep(THROTTLE_WAIT)
        data = _irc_welcome(ip, port, timeout)
    m = re.search(rb"running version Unreal([\d.]+)", data)
    return ("UnrealIRCd", m.group(1).decode()) if m else None


PROBES = {"dns": probe_dns, "smb": probe_smb, "irc": probe_irc}


def probe_version(ip: str, port: Port, timeout: float) -> tuple[str, str] | None:
    """(product, version) for a port whose banner had no version, or None. Never raises."""
    if port.version:
        return None
    probe = probe_tomcat if port.product == "Apache Tomcat" else PROBES.get(port.service)
    if not probe:
        return None
    try:
        return probe(ip, port.number, timeout)
    except OSError:  # closed, reset, timeout
        return None
