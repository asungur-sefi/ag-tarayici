import contextlib
import http.client
import io
import json
import os
import tempfile
import unittest
import urllib.error

from agtarayici.cve import build_query, cve_findings, lookup, normalize_version, parse_nvd
from agtarayici.models import Host, Port

FIX = os.path.join(os.path.dirname(__file__), "fixtures", "nvd_sample.json")
with open(FIX, encoding="utf-8") as f:
    SAMPLE = json.load(f)
DAY = 24 * 3600


class CountingFetch:
    def __init__(self, result=SAMPLE):
        self.calls, self.result = 0, result

    def __call__(self, params):
        self.calls += 1
        return self.result


class TestCve(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.cache = os.path.join(d.name, "cache.json")

    def test_normalize_version(self):
        self.assertEqual(normalize_version("4.7p1"), "4.7")
        self.assertEqual(normalize_version("2.3.4"), "2.3.4")
        self.assertEqual(normalize_version("abc"), "")

    def test_build_query(self):
        self.assertEqual(build_query("OpenSSH", "4.7p1")["virtualMatchString"], "cpe:2.3:a:openbsd:openssh:4.7")
        self.assertEqual(build_query("Apache httpd", "2.2.8")["virtualMatchString"], "cpe:2.3:a:apache:http_server:2.2.8")
        self.assertEqual(build_query("vsftpd", "2.3.4")["virtualMatchString"], "cpe:2.3:a:*:vsftpd:2.3.4")
        self.assertEqual(build_query("Samba", "3.0.20-Debian")["virtualMatchString"], "cpe:2.3:a:samba:samba:3.0.20")
        self.assertEqual(build_query("FooServer", "1.2")["keywordSearch"], "FooServer 1.2")

    def test_parse_nvd(self):
        cves = parse_nvd(SAMPLE)
        self.assertEqual([(c["id"], c["score"]) for c in cves], [("CVE-2011-2523", 9.8), ("CVE-2008-1657", 6.5)])
        self.assertTrue(cves[0]["summary"])

    def test_cache(self):
        fetch = CountingFetch()
        lookup("vsftpd", "2.3.4", self.cache, fetch=fetch, now=lambda: 1000.0)
        cves = lookup("vsftpd", "2.3.4", self.cache, fetch=fetch, now=lambda: 1000.0 + DAY)
        self.assertEqual((fetch.calls, cves[0]["id"]), (1, "CVE-2011-2523"))
        lookup("vsftpd", "2.3.4", self.cache, fetch=fetch, now=lambda: 1000.0 + 8 * DAY)
        self.assertEqual(fetch.calls, 2)

    def test_offline(self):
        def broken(params):
            raise urllib.error.URLError("no internet")
        self.assertIsNone(lookup("vsftpd", "2.3.4", self.cache, fetch=broken))
        self.assertFalse(os.path.exists(self.cache))

    def test_offline_stops_after_first_failure(self):
        calls = []
        def broken(params):
            calls.append(params)
            raise urllib.error.URLError("no internet")
        host = Host("10.0.0.5", ports=[Port(21, product="vsftpd", version="2.3.4"),
                                       Port(22, product="OpenSSH", version="4.7p1")])
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cve_findings(host, self.cache, fetch=broken), [])
        self.assertEqual(len(calls), 1)

    def test_cache_not_writable(self):
        path = os.path.join(os.path.dirname(self.cache), "no_such_dir", "cache.json")
        with contextlib.redirect_stderr(io.StringIO()):
            cves = lookup("vsftpd", "2.3.4", path, fetch=CountingFetch())
        self.assertEqual(cves[0]["id"], "CVE-2011-2523")

    def test_bad_responses(self):
        def truncated(params):
            raise http.client.IncompleteRead(b"{")
        cases = {"truncated": truncated, "not a dict": lambda p: [],
                 "missing cve": lambda p: {"vulnerabilities": [{"x": 1}]},
                 "missing cvssData": lambda p: {"vulnerabilities": [
                     {"cve": {"id": "CVE-1", "metrics": {"cvssMetricV31": [{}]}}}]}}
        for name, fetch in cases.items():
            with self.subTest(name), contextlib.redirect_stderr(io.StringIO()):
                self.assertIsNone(lookup("x", "1.0", self.cache, fetch=fetch))

    def test_findings(self):
        host = Host("10.0.0.5", ports=[Port(21, product="vsftpd", version="2.3.4"), Port(80, service="http")])
        findings = cve_findings(host, self.cache, fetch=CountingFetch())
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual((f.check_id, f.severity, f.port), ("cve-possible", "Critical", 21))
        self.assertEqual(f.title, "Possible known vulnerabilities in vsftpd 2.3.4")
        self.assertIn("CVE-2011-2523", f.detail)
        self.assertIn("backported", f.detail)


if __name__ == "__main__":
    unittest.main()
