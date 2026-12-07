import argparse
import json
import os
import sys
from concurrent.futures import ThreadPoolExecutor

from .banner import grab_banner, parse_banner
from .discovery import discover, guess_os, ping_ttl
from .models import Host
from .portscan import DEFAULT_TIMEOUT, scan_ports
from .probes import probe_version
from .checks import run_checks
from .cve import cve_findings
from .report import compare, format_table, new_port_findings, sort_findings, summary_line, write_reports
from .udp import scan_udp
from .targets import TOP_PORTS, needs_permission, parse_ports, parse_targets

PERMISSION_WARNING = (
    "error: some targets are public (internet) addresses.\n"
    "Scan only systems you own or have written permission to test.\n"
    "If you have permission, add --i-have-permission."
)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="agtarayici", description="Network scanner for pentest recon.")
    p.add_argument("target", help="IP or CIDR, e.g. 192.168.56.101 or 192.168.56.0/24")
    p.add_argument("-p", "--ports", help="ports, e.g. 22,80,8000-8100 (default: top ~110)")
    p.add_argument("--all-ports", action="store_true", help="scan all ports 1-65535")
    p.add_argument("--udp", action="store_true", help="also check SNMP (161) and DNS (53) over UDP")
    p.add_argument("--cve", action="store_true", help="look up possible CVEs for found versions (NVD, needs internet)")
    p.add_argument("--compare", metavar="FILE", help="compare with an older report .json and flag new ports")
    p.add_argument("--threads", type=int, default=100, help="parallel connections (default 100)")
    p.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT,
                   help=f"connect timeout in seconds (default {DEFAULT_TIMEOUT})")
    p.add_argument("-o", "--output", default="rapor", help="report file prefix (default: rapor)")
    p.add_argument("--i-have-permission", action="store_true",
                   help="allow public (non-private) targets")
    return p


def scan_host(ip: str, ports: list[int], timeout: float, threads: int) -> Host:
    """Scan ports, then read banners of the open ones."""
    print(f"[*] scanning {ip}", file=sys.stderr)
    results = scan_ports(ip, ports, timeout, threads)
    host = Host(ip=ip,
                ports=[p for p in results if p.state == "open"],
                closed=sum(p.state == "closed" for p in results),
                filtered=sum(p.state == "filtered" for p in results))
    with ThreadPoolExecutor(max_workers=threads) as pool:
        banners = pool.map(lambda p: grab_banner(ip, p.number, timeout), host.ports)
        for port, banner in zip(host.ports, banners):
            port.banner = banner
            port.service, port.product, port.version = parse_banner(banner, port.number)
        found = pool.map(lambda p: probe_version(ip, p, timeout), host.ports)  # services that wait for us
        for port, product_version in zip(host.ports, found):
            if product_version:
                port.product, port.version = product_version
    host.os_guess = guess_os(ping_ttl(ip, timeout), [p.banner for p in host.ports])
    return host


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.all_ports and args.ports:
        print("error: use -p or --all-ports, not both", file=sys.stderr)
        return 2
    if args.threads < 1 or args.timeout <= 0:
        print("error: --threads must be 1 or more and --timeout more than 0", file=sys.stderr)
        return 2
    if sys.platform == "win32" and args.timeout < 2.5:
        print("[!] on Windows a timeout under ~2.5 s can show closed ports as filtered", file=sys.stderr)
    try:
        ips = parse_targets(args.target)
        ports = parse_ports(args.ports) if args.ports else TOP_PORTS
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    if args.all_ports:
        ports = list(range(1, 65536))
    if needs_permission(ips) and not args.i_have_permission:
        print(PERMISSION_WARNING, file=sys.stderr)
        return 2
    out_dir = os.path.dirname(args.output)
    if out_dir and not os.path.isdir(out_dir):  # fail now, not after a long scan
        print(f"error: folder {out_dir} does not exist", file=sys.stderr)
        return 2
    old_scan = None
    if args.compare:  # read it before scanning, so a bad file fails fast
        try:
            with open(args.compare, encoding="utf-8") as f:
                old_scan = json.load(f)
            compare(old_scan, [])  # check its shape now, not after the scan
        except (OSError, ValueError, AttributeError, KeyError, TypeError) as e:
            print(f"error: cannot read {args.compare}: {e}", file=sys.stderr)
            return 2

    live = ips
    if len(ips) > 1:  # one target: the user says it is up, so skip discovery
        print(f"[*] looking for live hosts in {args.target}", file=sys.stderr)
        live = discover(ips, args.timeout, args.threads)
        print(f"[*] {len(live)}/{len(ips)} hosts alive", file=sys.stderr)
    # shortcut: hosts are scanned one after another; scan hosts in parallel too if big networks feel slow.
    hosts, findings = [], []
    for ip in live:
        host = scan_host(ip, ports, args.timeout, args.threads)
        findings += run_checks(host, args.timeout)
        if args.cve:
            findings += cve_findings(host)
        if args.udp:
            udp_ports, udp_findings = scan_udp(ip, args.timeout)
            host.ports += udp_ports
            findings += udp_findings
        hosts.append(host)

    changes = None
    if old_scan is not None:
        changes = compare(old_scan, hosts)
        findings += new_port_findings(changes[0])

    print(format_table(hosts))
    print()
    print(summary_line(findings))
    for f in sort_findings(findings):
        print(f"[{f.severity}] {f.ip}:{f.port} {f.title}")
    print()
    for path in write_reports(hosts, findings, args.output, changes):
        print(f"[+] report saved: {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
