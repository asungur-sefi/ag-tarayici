import re
import socket
import ssl

TLS_PORTS = {443, 465, 636, 993, 995, 8443}
HTTP_PORTS = {80, 443, 5000, 8000, 8008, 8080, 8443, 8888}
FTP_PORTS = {21, 2121}
FTP_WAIT = 15.0  # ProFTPD waits ~10 s for a reverse DNS lookup before it says "220"

SERVICE_NAMES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "smb", 143: "imap", 443: "https",
    445: "smb", 465: "smtps", 512: "rexec", 513: "rlogin", 514: "rsh", 993: "imaps",
    995: "pop3s", 1099: "java-rmi", 1433: "mssql", 1524: "bindshell", 2049: "nfs",
    2121: "ftp", 2375: "docker", 3306: "mysql", 3389: "rdp", 3632: "distccd",
    5432: "postgresql", 5900: "vnc", 6000: "x11", 6379: "redis", 6667: "irc",
    8009: "ajp13", 8080: "http", 8180: "http", 8443: "https", 9200: "elasticsearch",
    11211: "memcached", 27017: "mongodb",
}

# (regex, service, product). Group 1, if it matched, is the version.
# Specific rules first, generic ones last.
RULES = [
    (r"^SSH-[\d.]+-OpenSSH_([\w.]+)", "ssh", "OpenSSH"),
    (r"^SSH-[\d.]+-dropbear_([\w.]+)", "ssh", "Dropbear"),
    (r"^SSH-", "ssh", ""),
    (r"vsFTPd ([\d.]+)", "ftp", "vsftpd"),
    (r"ProFTPD ([\d.]+\w*)", "ftp", "ProFTPD"),
    (r"^220[^\n]*FTP", "ftp", ""),
    (r"Server: Apache-Coyote", "http", "Apache Tomcat"),  # before "Apache\b", which matches it too
    (r"Server: Apache/([\d.]+)", "http", "Apache httpd"),
    (r"Server: Apache\b", "http", "Apache httpd"),
    (r"Server: nginx(?:/([\d.]+))?", "http", "nginx"),
    (r"Server: Microsoft-IIS/([\d.]+)", "http", "Microsoft IIS"),
    (r"trying to access MongoDB over HTTP", "mongodb", "MongoDB"),  # before "^HTTP/"
    (r"^HTTP/", "http", ""),
    (r"ESMTP Postfix", "smtp", "Postfix"),
    (r"^220[^\n]*SMTP", "smtp", ""),
    (r"^[^\n]{0,4}\n(\d+\.\d+\.\d+[a-z]?)", "mysql", "MySQL"),  # MySQL greeting packet
    (r"^(?:\+PONG|-NOAUTH|-ERR)", "redis", "Redis"),
    (r"NOTICE AUTH", "irc", ""),
]


def parse_banner(banner: str, port: int) -> tuple[str, str, str]:
    """Return (service, product, version) from a banner; fall back to the port's usual service."""
    for pattern, service, product in RULES:
        m = re.search(pattern, banner, re.IGNORECASE)
        if m:
            version = (m.group(1) or "") if m.groups() else ""
            if service == "http" and port in TLS_PORTS:
                service = "https"
            return service, product, version
    return SERVICE_NAMES.get(port, ""), "", ""


def _recv(sock) -> bytes:
    try:
        return sock.recv(2048)
    except OSError:  # timeout: the service waits for us to speak first
        return b""


def grab_banner(ip: str, port: int, timeout: float) -> str:
    """Read what the service says. If it says nothing, try an HTTP request. Never raises."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as raw:
            sock = raw
            if port in TLS_PORTS:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE  # we only read, we do not trust
                sock = ctx.wrap_socket(raw)  # takes over raw's connection, so close sock too
            with sock:
                if port in FTP_PORTS:
                    sock.settimeout(max(timeout, FTP_WAIT))
                data = _recv(sock)
                if not data:
                    sock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
                    data = _recv(sock)
    except OSError:  # refused, unreachable, TLS failure (ssl.SSLError is an OSError)
        return ""
    text = data.decode("latin-1")  # never fails: every byte maps to one character
    return "".join(c for c in text if c.isprintable() or c in "\r\n")[:512]
