"""Possible CVEs for a product version, from the NVD API, with a 7-day file cache.
Results are "possible": Linux distributions often fix bugs without changing the version (backport)."""

import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

from .models import Finding, Host

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CACHE_PATH = os.path.join(os.path.expanduser("~"), ".agtarayici_cache.json")
CACHE_DAYS = 7
MIN_GAP = 6.0  # NVD allows 5 requests per 30 s without an API key

# our product name -> NVD CPE "vendor:product". Fixed vendors stop generic names like
# "http_server" from matching other vendors' products. "*" only where the vendor name
# changed over time (vsftpd became "vsftpd_project", nginx moved to "f5").
CPE_PRODUCTS = {
    "OpenSSH": "openbsd:openssh", "vsftpd": "*:vsftpd", "ProFTPD": "proftpd:proftpd",
    "Apache httpd": "apache:http_server", "nginx": "*:nginx", "MySQL": "oracle:mysql",
    "Postfix": "postfix:postfix", "Microsoft IIS": "microsoft:internet_information_services",
    "Samba": "samba:samba", "ISC BIND": "isc:bind", "UnrealIRCd": "unrealircd:unrealircd",
    "Apache Tomcat": "apache:tomcat",
}

# shortcut: not thread-safe; cve_findings asks one port at a time. Add a lock if lookups go parallel.
_last_request = 0.0


def normalize_version(version: str) -> str:
    m = re.match(r"\d+(\.\d+)*", version)
    return m.group() if m else ""


def build_query(product: str, version: str) -> dict[str, str]:
    ver = normalize_version(version)
    if product in CPE_PRODUCTS:
        # virtualMatchString also matches version ranges ("all versions before 7.7")
        # shortcut: one page of 2000 CVEs, no paging; enough for any single version we have seen.
        return {"virtualMatchString": f"cpe:2.3:a:{CPE_PRODUCTS[product]}:{ver}", "resultsPerPage": "2000"}
    return {"keywordSearch": f"{product} {ver}", "resultsPerPage": "2000"}


def _score(metrics: dict) -> float:
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if metrics.get(key):
            return float(metrics[key][0]["cvssData"]["baseScore"])
    return 0.0


def parse_nvd(data: dict) -> list[dict]:
    cves = []
    for item in data.get("vulnerabilities", []):
        cve = item["cve"]
        summary = next((d["value"] for d in cve.get("descriptions", []) if d["lang"] == "en"), "")
        cves.append({"id": cve["id"], "score": _score(cve.get("metrics", {})), "summary": summary[:200]})
    return sorted(cves, key=lambda c: c["score"], reverse=True)


def _fetch_nvd(params: dict) -> dict:
    global _last_request
    wait = MIN_GAP - (time.monotonic() - _last_request)
    if wait > 0:
        time.sleep(wait)
    _last_request = time.monotonic()
    url = NVD_URL + "?" + urllib.parse.urlencode(params, safe=":*")
    req = urllib.request.Request(url, headers={"User-Agent": "agtarayici"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.load(resp)


def _load_cache(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}  # no cache yet, or a broken file: start fresh


def lookup(product: str, version: str, cache_path: str = CACHE_PATH, fetch=None, now=time.time) -> list[dict] | None:
    """CVEs for product+version, newest cache first. Network errors give None and a warning."""
    key = f"{product}|{normalize_version(version)}"
    cache = _load_cache(cache_path)
    entry = cache.get(key)
    if entry and now() - entry["time"] < CACHE_DAYS * 24 * 3600:
        return entry["cves"]
    try:
        cves = parse_nvd((fetch or _fetch_nvd)(build_query(product, version)))
    except Exception as e:  # network errors, cut-off or strange answers: warn and go on without CVEs
        print(f"[!] CVE lookup failed for {product} {version}: {e}", file=sys.stderr)
        return None
    cache[key] = {"time": now(), "cves": cves}
    try:
        with open(cache_path, "w", encoding="utf-8") as f:
            json.dump(cache, f)
    except OSError as e:  # the scan result matters more than the cache
        print(f"[!] cannot write CVE cache {cache_path}: {e}", file=sys.stderr)
    return cves


def _severity(score: float) -> str:
    if score >= 9:
        return "Critical"
    if score >= 7:
        return "High"
    if score >= 4:
        return "Medium"
    return "Low"


def cve_findings(host: Host, cache_path: str = CACHE_PATH, fetch=None) -> list[Finding]:
    findings = []
    for port in host.ports:
        if not (port.product and normalize_version(port.version)):
            continue
        cves = lookup(port.product, port.version, cache_path, fetch)
        if cves is None:  # NVD unreachable: do not wait 30 s more for every other port
            break
        if not cves:
            continue
        top = cves[:5]
        lines = [f"- {c['id']} (CVSS {c['score']}): {c['summary']}" for c in top]
        more = f"\n- ... and {len(cves) - 5} more" if len(cves) > 5 else ""
        findings.append(Finding(
            host.ip, port.number, "cve-possible", _severity(top[0]["score"]),
            f"Possible known vulnerabilities in {port.product} {port.version}",
            "NVD lists these CVEs for this version:\n" + "\n".join(lines) + more +
            "\n\nVersion numbers can hide backported fixes. Check the vendor's notes before you report them.",
            f"Update {port.product} to the latest version, or confirm that your vendor has patched these CVEs."))
    return findings
