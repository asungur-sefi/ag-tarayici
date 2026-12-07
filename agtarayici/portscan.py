import socket
import sys
from concurrent.futures import ThreadPoolExecutor

from .models import Port

# shortcut: Windows retries a refused connect and answers after ~2 s, so a 1 s
# timeout would turn closed ports into "filtered". Linux answers at once, so 1 s is enough there.
DEFAULT_TIMEOUT = 3.0 if sys.platform == "win32" else 1.0


def scan_port(ip: str, port: int, timeout: float) -> str:
    """TCP connect scan of one port: open, closed or filtered."""
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return "open"  # the 3-way handshake finished
    except ConnectionRefusedError:
        return "closed"  # the host answered with RST: it is up, nothing listens
    except OSError:
        return "filtered"  # no answer (timeout) or unreachable: a firewall may drop it


def scan_ports(ip: str, ports: list[int], timeout: float, threads: int) -> list[Port]:
    """Scan many ports at the same time; return all of them sorted by number."""
    with ThreadPoolExecutor(max_workers=threads) as pool:
        states = pool.map(lambda p: scan_port(ip, p, timeout), ports)
        return sorted((Port(number=p, state=s) for p, s in zip(ports, states)),
                      key=lambda port: port.number)
