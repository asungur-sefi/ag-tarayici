import json
from dataclasses import asdict
from datetime import datetime

from . import __version__
from .models import SEVERITY_ORDER, Finding, Host

COLUMNS = ["HOST", "PORT", "STATE", "SERVICE", "PRODUCT", "VERSION"]


def format_table(hosts: list[Host]) -> str:
    """Plain text table of open ports, one row per port."""
    rows = [COLUMNS] + [
        [h.ip, f"{p.number}/{p.protocol}", p.state, p.service, p.product, p.version]
        for h in hosts for p in h.ports
    ]
    widths = [max(len(row[i]) for row in rows) for i in range(len(COLUMNS))]
    lines = ["  ".join(cell.ljust(w) for cell, w in zip(row, widths)).rstrip() for row in rows]
    # a live host with nothing open would otherwise vanish from the table
    lines += [f"{h.ip}  no open ports ({h.closed} closed, {h.filtered} filtered)" for h in hosts if not h.ports]
    return "\n".join(lines)


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (SEVERITY_ORDER.index(f.severity), f.ip, f.port))


def summary_line(findings: list[Finding]) -> str:
    counts = [f"{sum(f.severity == s for f in findings)} {s}" for s in SEVERITY_ORDER]
    return "Findings: " + ", ".join(counts)


Change = tuple[str, int, str]  # (ip, port, protocol)


def compare(old_json: dict, hosts: list[Host]) -> tuple[list[Change], list[Change]]:
    """(new open ports, ports that were open before and are not now)."""
    # shortcut: a port outside this scan's -p range counts as closed; use the same options for both scans.
    before = {(h["ip"], p["number"], p.get("protocol", "tcp"))
              for h in old_json.get("hosts", []) for p in h.get("ports", []) if p.get("state", "open") == "open"}
    now = {(h.ip, p.number, p.protocol) for h in hosts for p in h.ports if p.state == "open"}
    return sorted(now - before), sorted(before - now)


def new_port_findings(new: list[Change]) -> list[Finding]:
    return [Finding(ip, port, "new-port", "Medium", f"Port {port}/{proto} opened since last scan",
                    "This port was not open in the previous scan. New services are often test setups or forgotten changes.",
                    "Find out who opened it and why. Close it if nobody needs it.")
            for ip, port, proto in new]


def to_markdown(hosts: list[Host], findings: list[Finding],
                changes: tuple[list[Change], list[Change]] | None = None) -> str:
    open_ports = sum(len(h.ports) for h in hosts)
    lines = [
        "# Scan Report", "",
        f"Date: {datetime.now():%Y-%m-%d %H:%M}", "",
        "## Summary", "",
        f"- Hosts: {len(hosts)}",
        f"- Open ports: {open_ports}",
        f"- {summary_line(findings)}", "",
        "## Findings", "",
    ]
    if not findings:
        lines += ["No findings.", ""]
    for f in sort_findings(findings):
        lines += [f"### [{f.severity}] {f.title} — {f.ip}:{f.port}", "", f.detail, "", f"**Fix:** {f.fix}", ""]
    if changes is not None:
        new, closed = changes
        lines += ["## Changes since last scan", ""]
        lines += [f"- New: {ip}:{port}/{proto}" for ip, port, proto in new]
        lines += [f"- Closed: {ip}:{port}/{proto}" for ip, port, proto in closed]
        lines += ["- No changes." if not new and not closed else "", ""]
    lines += ["## Hosts", ""]
    for h in hosts:
        lines += [f"### {h.ip}", "", f"- OS guess: {h.os_guess}",
                  f"- Closed ports: {h.closed}, filtered ports: {h.filtered}", ""]
        if h.ports:
            lines += ["| Port | Service | Product | Version |", "|---|---|---|---|"]
            lines += [f"| {p.number}/{p.protocol} | {p.service} | {p.product} | {p.version} |" for p in h.ports]
            lines.append("")
    return "\n".join(lines)


def to_json(hosts: list[Host], findings: list[Finding]) -> str:
    return json.dumps({
        "version": __version__,
        "scanned_at": datetime.now().isoformat(timespec="seconds"),
        "hosts": [asdict(h) for h in hosts],
        "findings": [asdict(f) for f in sort_findings(findings)],
    }, indent=2)


def write_reports(hosts: list[Host], findings: list[Finding], prefix: str,
                  changes: tuple[list[Change], list[Change]] | None = None) -> list[str]:
    paths = []
    for ext, text in ((".md", to_markdown(hosts, findings, changes)), (".json", to_json(hosts, findings))):
        with open(prefix + ext, "w", encoding="utf-8") as f:
            f.write(text)
        paths.append(prefix + ext)
    return paths
