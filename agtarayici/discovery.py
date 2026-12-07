import ipaddress
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

from .portscan import scan_port

# Ports that most Linux and Windows hosts answer on (open or with RST).
DISCOVERY_PORTS = [22, 80, 135, 139, 443, 445, 3389]

MAC = r"(?:[0-9a-f]{2}[-:]){5}[0-9a-f]{2}"
BROADCAST_MAC = re.compile(r"ff[-:]ff[-:]ff[-:]ff[-:]ff[-:]ff", re.IGNORECASE)

# (text in a banner, OS name). Ubuntu before Debian: Ubuntu banners say both.
OS_HINTS = [
    ("ubuntu", "Linux (Ubuntu)"),
    ("debian", "Linux (Debian)"),
    ("centos", "Linux (RHEL family)"),
    ("red hat", "Linux (RHEL family)"),
    ("microsoft", "Windows"),
    ("windows", "Windows"),
]


def is_alive(ip: str, timeout: float) -> bool:
    """A host is up if any common port is open, or answers with RST (closed)."""
    return any(scan_port(ip, port, timeout) != "filtered" for port in DISCOVERY_PORTS)


def _run(cmd: list[str], timeout: float) -> str:
    try:
        out = subprocess.run(cmd, capture_output=True, timeout=timeout).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return out.decode(errors="replace")  # Turkish Windows output is not UTF-8; IPs are ASCII


def parse_arp(output: str) -> set[str]:
    """IPs from 'arp -a' lines that have a real MAC (no broadcast, no multicast)."""
    ips = set()
    for line in output.splitlines():
        ip = re.search(r"\d+\.\d+\.\d+\.\d+", line)
        if not ip or not re.search(MAC, line, re.IGNORECASE) or BROADCAST_MAC.search(line):
            continue
        if not ipaddress.ip_address(ip.group()).is_multicast:
            ips.add(ip.group())
    return ips


def parse_ttl(output: str) -> int | None:
    m = re.search(r"ttl[=:]\s*(\d+)", output, re.IGNORECASE)
    return int(m.group(1)) if m else None


def ping_ttl(ip: str, timeout: float) -> int | None:
    if sys.platform == "win32":
        cmd = ["ping", "-n", "1", "-w", str(int(timeout * 1000)), ip]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, int(timeout))), ip]
    return parse_ttl(_run(cmd, timeout + 2))


def guess_os(ttl: int | None, banners: list[str]) -> str:
    """Banner words are the best hint; the ping TTL is the fallback.
    Linux starts TTL at 64, Windows at 128, network devices at 255; each router hop lowers it by 1."""
    text = " ".join(banners).lower()
    for word, name in OS_HINTS:
        if word in text:
            return name
    if ttl is None:
        return "Unknown"
    if ttl <= 64:
        return "Linux/Unix"
    if ttl <= 128:
        return "Windows"
    return "Network device"


def discover(ips: list[str], timeout: float, threads: int) -> list[str]:
    """Live hosts: TCP answers, plus hosts the OS learned in its ARP table (local network)."""
    with ThreadPoolExecutor(max_workers=threads) as pool:
        alive = {ip for ip, up in zip(ips, pool.map(lambda ip: is_alive(ip, timeout), ips)) if up}
    # Our connect attempts made the OS send ARP requests; a host behind a firewall
    # that drops every port still answers ARP, so it shows up here.
    table = _run(["arp", "-a"], 10) or _run(["ip", "neigh"], 10)  # new Linux has no "arp" command
    alive |= parse_arp(table) & set(ips)
    return sorted(alive, key=ipaddress.ip_address)
