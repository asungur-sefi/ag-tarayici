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
    return "\n".join("  ".join(cell.ljust(w) for cell, w in zip(row, widths)).rstrip() for row in rows)


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (SEVERITY_ORDER.index(f.severity), f.ip, f.port))


def summary_line(findings: list[Finding]) -> str:
    counts = [f"{sum(f.severity == s for f in findings)} {s}" for s in SEVERITY_ORDER]
    return "Findings: " + ", ".join(counts)


def to_markdown(hosts: list[Host], findings: list[Finding]) -> str:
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


def write_reports(hosts: list[Host], findings: list[Finding], prefix: str) -> list[str]:
    paths = []
    for ext, text in ((".md", to_markdown(hosts, findings)), (".json", to_json(hosts, findings))):
        with open(prefix + ext, "w", encoding="utf-8") as f:
            f.write(text)
        paths.append(prefix + ext)
    return paths
