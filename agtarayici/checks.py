"""Finding checks. Each check looks at one open port and returns a Finding or None.
A check never raises: a network error means "could not prove it", so None."""

import ftplib
import http.client
import socket
import ssl

from .models import Finding, Host, Port


def http_get(ip: str, port: int, path: str, timeout: float, tls: bool = False) -> tuple[int, dict[str, str], str] | None:
    """GET a page. Returns (status, headers with lower-case names, body) or None on any error."""
    if tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE  # we only read the page; the certificate has its own check
        conn = http.client.HTTPSConnection(ip, port, timeout=timeout, context=ctx)
    else:
        conn = http.client.HTTPConnection(ip, port, timeout=timeout)
    try:
        conn.request("GET", path, headers={"User-Agent": "agtarayici"})
        resp = conn.getresponse()
        body = resp.read(65536).decode(errors="replace")
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, body
    except (OSError, http.client.HTTPException):
        return None
    finally:
        conn.close()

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


def check_ftp_anon(ip: str, port: Port, timeout: float) -> Finding | None:
    if port.service != "ftp":
        return None
    try:
        with ftplib.FTP(timeout=timeout) as ftp:
            ftp.connect(ip, port.number)
            ftp.login("anonymous", "anonymous@example.com")  # the public guest account, not a password guess
    except (OSError, ftplib.Error, EOFError):
        return None
    return Finding(ip, port.number, "ftp-anon", "High", "FTP allows anonymous login",
                   "Anyone can log in as 'anonymous' without a password. They may read or upload files.",
                   "Turn off anonymous login (in vsftpd: anonymous_enable=NO).")


def check_redis_noauth(ip: str, port: Port, timeout: float) -> Finding | None:
    if port.number != 6379 and port.service != "redis":
        return None
    try:
        with socket.create_connection((ip, port.number), timeout=timeout) as sock:
            sock.sendall(b"PING\r\n")
            reply = sock.recv(64)
    except OSError:
        return None
    if not reply.startswith(b"+PONG"):
        return None
    return Finding(ip, port.number, "redis-noauth", "Critical", "Redis has no password",
                   "Anyone can read and change all data. Attackers often use open Redis to write files and take over the server.",
                   "Set a password (requirepass), listen only on 127.0.0.1 (bind), and block port 6379 with a firewall.")


def check_docker_api(ip: str, port: Port, timeout: float) -> Finding | None:
    if port.number != 2375 and port.service != "docker":
        return None
    resp = http_get(ip, port.number, "/version", timeout)
    if not resp or resp[0] != 200 or '"ApiVersion"' not in resp[2]:
        return None
    return Finding(ip, port.number, "docker-api", "Critical", "Docker API is open without authentication",
                   "Anyone can start containers on this host. This gives full control of the server.",
                   "Do not expose the Docker socket on TCP. If you must, use TLS client certificates (port 2376).")


def check_elastic_noauth(ip: str, port: Port, timeout: float) -> Finding | None:
    if port.number != 9200 and port.service != "elasticsearch":
        return None
    resp = http_get(ip, port.number, "/", timeout)
    if not resp or resp[0] != 200 or '"cluster_name"' not in resp[2]:
        return None
    return Finding(ip, port.number, "elastic-noauth", "High", "Elasticsearch is open without authentication",
                   "Anyone can read, change or delete all indexed data.",
                   "Turn on security (xpack.security.enabled: true) and block port 9200 from the network.")


CHECKS = [check_telnet, check_risky_port, check_version_disclosure,
          check_ftp_anon, check_redis_noauth, check_docker_api, check_elastic_noauth]


def run_checks(host: Host, timeout: float) -> list[Finding]:
    findings = []
    for port in host.ports:
        for check in CHECKS:
            finding = check(host.ip, port, timeout)
            if finding:
                findings.append(finding)
    return findings
