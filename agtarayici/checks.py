"""Finding checks. Each check looks at one open port and returns a Finding or None.
A check never raises: a network error means "could not prove it", so None."""

from .models import Finding, Host, Port

# port: (name, severity, why it is risky)
RISKY_PORTS = {
    3389: ("RDP", "Medium", "Remote Desktop is a common target for password guessing and has had serious bugs (BlueKeep)."),
    5900: ("VNC", "Medium", "VNC often uses weak or no passwords and sends data without encryption."),
    445: ("SMB", "Medium", "SMB file sharing has had serious bugs (EternalBlue) and leaks information about the host."),
    3306: ("MySQL", "Medium", "A database should not be reachable from the network. Attackers try default passwords."),
    5432: ("PostgreSQL", "Medium", "A database should not be reachable from the network. Attackers try default passwords."),
    1433: ("MSSQL", "Medium", "A database should not be reachable from the network. Attackers try default passwords."),
    27017: ("MongoDB", "Medium", "Old MongoDB setups often have no password at all."),
}
DEV_PORTS = {8000, 8080, 5000, 8888}


def check_telnet(ip: str, port: Port, timeout: float) -> Finding | None:
    if port.number != 23 and port.service != "telnet":
        return None
    return Finding(ip, port.number, "telnet-open", "High", "Telnet service is open",
                   "Telnet sends usernames and passwords as plain text. Anyone on the network can read them.",
                   "Turn off Telnet. Use SSH instead.")


def check_risky_port(ip: str, port: Port, timeout: float) -> Finding | None:
    if port.number in RISKY_PORTS:
        name, severity, why = RISKY_PORTS[port.number]
        return Finding(ip, port.number, "risky-port", severity, f"{name} is reachable from the network", why,
                       f"Close port {port.number} with a firewall, or allow it only from trusted admin IPs.")
    if port.number in DEV_PORTS:
        return Finding(ip, port.number, "risky-port", "Info", f"Port {port.number} is open (development server left open?)",
                       "Developers often run test servers on this port and forget them. Test servers are rarely hardened.",
                       "Check who owns this service. Stop it if nobody needs it.")
    return None


def check_version_disclosure(ip: str, port: Port, timeout: float) -> Finding | None:
    if not port.version:
        return None
    return Finding(ip, port.number, "version-disclosure", "Low",
                   f"Service shows its version: {port.product} {port.version}",
                   "The banner tells attackers the exact version, so they can look up known bugs quickly.",
                   "Hide the version in the service settings (for example ServerTokens Prod in Apache). Keep the software updated.")


CHECKS = [check_telnet, check_risky_port, check_version_disclosure]


def run_checks(host: Host, timeout: float) -> list[Finding]:
    findings = []
    for port in host.ports:
        for check in CHECKS:
            finding = check(host.ip, port, timeout)
            if finding:
                findings.append(finding)
    return findings
