from dataclasses import dataclass, field

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Info"]


@dataclass
class Port:
    number: int
    protocol: str = "tcp"
    state: str = "open"  # open / closed / filtered
    service: str = ""
    product: str = ""
    version: str = ""
    banner: str = ""


@dataclass
class Host:
    ip: str
    alive: bool = True
    os_guess: str = "Unknown"
    ports: list[Port] = field(default_factory=list)  # open ports only
    closed: int = 0
    filtered: int = 0


@dataclass
class Finding:
    ip: str
    port: int
    check_id: str
    severity: str
    title: str
    detail: str
    fix: str
