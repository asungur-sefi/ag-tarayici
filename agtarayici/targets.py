import ipaddress

MAX_ADDRESSES = 65536  # a /16; bigger ranges take hours and are usually a typo

# Nmap top-100 TCP ports, plus services that pentesters care about
# (Metasploitable 2 services, databases and admin APIs).
TOP_PORTS = sorted({
    7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119,
    135, 139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514, 515, 543,
    544, 548, 554, 587, 631, 646, 873, 990, 993, 995, 1025, 1026, 1027, 1028, 1029,
    1110, 1433, 1720, 1723, 1755, 1900, 2000, 2001, 2049, 2121, 2717, 3000, 3128,
    3306, 3389, 3986, 4899, 5000, 5009, 5051, 5060, 5101, 5190, 5357, 5432, 5631,
    5666, 5800, 5900, 6000, 6001, 6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443,
    8888, 9100, 9999, 10000, 32768, 49152, 49153, 49154, 49155, 49156, 49157,
    # extra
    512, 1099, 1524, 2375, 3632, 6379, 6667, 8180, 9200, 11211, 27017,
})


def parse_targets(target: str) -> list[str]:
    """Turn '192.168.1.5' or '192.168.1.0/24' into a list of IP strings."""
    if "/" not in target:
        return [str(ipaddress.ip_address(target))]
    net = ipaddress.ip_network(target, strict=False)
    if net.num_addresses > MAX_ADDRESSES:
        raise ValueError(f"{target} has {net.num_addresses} addresses; the limit is {MAX_ADDRESSES} (/16)")
    return [str(ip) for ip in net.hosts()]


def needs_permission(ips: list[str]) -> bool:
    """True if any target is outside private ranges (internet addresses)."""
    return any(not ipaddress.ip_address(ip).is_private for ip in ips)


def parse_ports(spec: str) -> list[int]:
    """Turn '22,80,8000-8100' into a sorted list of unique ports."""
    ports = set()
    for part in spec.split(","):
        start, _, end = part.strip().partition("-")
        first, last = int(start), int(end or start)  # int() raises ValueError on junk
        if not 1 <= first <= last <= 65535:
            raise ValueError(f"bad port range: {part}")
        ports.update(range(first, last + 1))
    return sorted(ports)
