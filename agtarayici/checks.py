"""Finding checks. Each check looks at one open port and returns a Finding or None.
A check never raises: a network error means "could not prove it", so None."""

import ftplib
import http.client
import re
import socket
import ssl
import sys
import warnings

from .banner import HTTP_PORTS, TLS_PORTS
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
    512: ("rexec", "High", "The r-services send passwords as plain text and often trust other hosts without any password."),
    513: ("rlogin", "High", "The r-services send passwords as plain text and often trust other hosts without any password."),
    514: ("rsh", "High", "The r-services send passwords as plain text and often trust other hosts without any password."),
    3632: ("distccd", "High", "distcc runs compile commands for anyone who can connect (CVE-2004-2687 gives a shell)."),
    2049: ("NFS", "Medium", "NFS shares are often exported to everyone, so attackers can read or write files."),
}
DEV_PORTS = {8000, 8080, 5000, 8888}


def check_telnet(ip: str, port: Port, timeout: float) -> Finding | None:
    if port.number != 23 and port.service != "telnet":
        return None
    return Finding(ip, port.number, "telnet-open", "High", "Telnet service is open",
                   "Telnet sends usernames and passwords as plain text. Anyone on the network can read them.",
                   "Turn off Telnet. Use SSH instead.")


# Last line of the banner looks like a shell prompt:
# user@host:/path# , [root@host ~]# , sh-4.2# , bash-5.1$ , C:\Windows\system32>
SHELL_PROMPT = re.compile(r"^(?:(?:\S+@\S+:\S*|\[\S+@\S+ [^\]]*\]|(?:ba)?sh-[\d.]+)[#$]|[A-Za-z]:\\[^>]*>)$")


def check_open_shell(ip: str, port: Port, timeout: float) -> Finding | None:
    """Only reads the banner; we never send a command."""
    lines = port.banner.rstrip().splitlines()
    if not lines or not SHELL_PROMPT.match(lines[-1].strip()):
        return None
    return Finding(ip, port.number, "open-shell", "Critical", "Shell prompt without login",
                   f"The service shows a command prompt ('{lines[-1].strip()}') before any password. "
                   "Anyone who connects can run commands (a backdoor or bind shell).",
                   "Find and stop the process on this port. Treat the host as compromised and investigate.")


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
        with ftplib.FTP(timeout=timeout, encoding="latin-1") as ftp:  # greetings are not always UTF-8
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


DEFAULT_PAGES = ["It works!", "Apache2 Ubuntu Default Page", "Welcome to nginx!",
                 "IIS Windows Server", "Internet Information Services",
                 "setup Tomcat successfully", "successfully installed Tomcat"]
SECURITY_HEADERS = ["x-frame-options", "content-security-policy", "x-content-type-options"]


def _is_tls(port: Port) -> bool:
    return port.number in TLS_PORTS or port.service == "https"


def _web_page(ip: str, port: Port, timeout: float) -> tuple[int, dict[str, str], str] | None:
    """GET / if this port is a web site (APIs like Docker and Elasticsearch have their own checks)."""
    if port.number in (2375, 9200):
        return None
    if port.service not in ("http", "https") and port.number not in HTTP_PORTS:
        return None
    return http_get(ip, port.number, "/", timeout, tls=_is_tls(port))


def check_http_dirlist(ip: str, port: Port, timeout: float) -> Finding | None:
    page = _web_page(ip, port, timeout)
    if not page or "Index of /" not in page[2]:
        return None
    return Finding(ip, port.number, "http-dirlist", "Medium", "Web server lists directory contents",
                   "Anyone can see every file in the folder, including backups and config files.",
                   "Turn off directory listing (Apache: Options -Indexes, nginx: autoindex off).")


def check_http_default(ip: str, port: Port, timeout: float) -> Finding | None:
    page = _web_page(ip, port, timeout)
    if not page:
        return None
    match = next((text for text in DEFAULT_PAGES if text in page[2]), None)
    if not match:
        return None
    return Finding(ip, port.number, "http-default", "Low", f"Default web page is shown ('{match}')",
                   "The server was installed and never set up. Forgotten servers are rarely patched.",
                   "Remove the default page, or turn off the web server if nobody uses it.")


def check_http_headers(ip: str, port: Port, timeout: float) -> Finding | None:
    page = _web_page(ip, port, timeout)
    if not page:
        return None
    wanted = SECURITY_HEADERS + (["strict-transport-security"] if _is_tls(port) else [])
    missing = [h for h in wanted if h not in page[1]]
    if not missing:
        return None
    return Finding(ip, port.number, "http-headers", "Low", "Security headers are missing",
                   "Missing: " + ", ".join(missing) + ". These headers help browsers stop clickjacking and some XSS attacks.",
                   "Add the missing headers in the web server or application settings.")


def classify_cert_error(message: str) -> str | None:
    message = message.lower()
    if "expired" in message:
        return "expired"
    if "self-signed" in message or "self signed" in message:
        return "self-signed"
    if "unable to get local issuer" in message:
        return "untrusted"
    return None


def check_tls_cert(ip: str, port: Port, timeout: float) -> Finding | None:
    if not _is_tls(port):
        return None
    ctx = ssl.create_default_context()  # checks the certificate against the system's trusted CAs
    ctx.check_hostname = False  # we connect by IP, so the name never matches
    try:
        with socket.create_connection((ip, port.number), timeout=timeout) as raw, ctx.wrap_socket(raw):
            return None
    except ssl.SSLCertVerificationError as e:
        reason = classify_cert_error(e.verify_message or "")
    except OSError:
        return None
    if not reason:
        return None
    return Finding(ip, port.number, "tls-cert", "Medium", f"TLS certificate is {reason}",
                   "Browsers show a warning, and users learn to click through it. This makes man-in-the-middle attacks easy.",
                   "Use a valid certificate from a trusted CA (for example Let's Encrypt) and renew it on time.")


def check_tls_old(ip: str, port: Port, timeout: float) -> Finding | None:
    if not _is_tls(port):
        return None
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with warnings.catch_warnings():  # Python warns that TLS 1.0/1.1 are old; that is the point
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx.minimum_version = ssl.TLSVersion.TLSv1
            ctx.maximum_version = ssl.TLSVersion.TLSv1_1
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    except (ValueError, ssl.SSLError):
        return _tls_old_untested(ip, port)
    try:
        with socket.create_connection((ip, port.number), timeout=timeout) as raw, ctx.wrap_socket(raw):
            pass
    except ssl.SSLError as e:
        if e.reason in ("NO_PROTOCOLS_AVAILABLE", "UNSUPPORTED_PROTOCOL") and "ALERT" not in str(e):
            return _tls_old_untested(ip, port)  # our OpenSSL refused to try; do not report "safe"
        return None  # the server said no: good
    except OSError:
        return None
    return Finding(ip, port.number, "tls-old", "Medium", "Server accepts old TLS (1.0 or 1.1)",
                   "TLS 1.0 and 1.1 have known weaknesses and are turned off in modern browsers.",
                   "Allow only TLS 1.2 and TLS 1.3 in the server settings.")


def _tls_old_untested(ip: str, port: Port) -> Finding:
    return Finding(ip, port.number, "tls-old", "Info", "Old TLS check could not run on this computer",
                   "The local OpenSSL does not support TLS 1.0/1.1, so this port was not tested.",
                   "Test with another tool, for example: nmap --script ssl-enum-ciphers -p PORT HOST")


CHECKS = [check_telnet, check_open_shell, check_risky_port, check_version_disclosure,
          check_ftp_anon, check_redis_noauth, check_docker_api, check_elastic_noauth,
          check_http_dirlist, check_http_default, check_http_headers, check_tls_cert, check_tls_old]


def run_checks(host: Host, timeout: float) -> list[Finding]:
    findings = []
    for port in host.ports:
        for check in CHECKS:
            try:
                finding = check(host.ip, port, timeout)
            except Exception as e:  # backstop: one strange service must not lose the whole scan
                print(f"[!] {check.__name__} failed on {host.ip}:{port.number}: {e!r}", file=sys.stderr)
                continue
            if finding:
                findings.append(finding)
    return findings
