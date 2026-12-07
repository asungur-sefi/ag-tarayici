import json
import unittest

from agtarayici.models import Finding, Host, Port
from agtarayici.report import format_table, sort_findings, to_json, to_markdown


def finding(severity, ip="10.0.0.1", port=21):
    return Finding(ip, port, "test", severity, f"{severity} title", "detail", "do this")


HOSTS = [Host("10.0.0.1", os_guess="Linux/Unix", closed=5, filtered=2,
              ports=[Port(21, service="ftp", product="vsftpd", version="2.3.4")])]


class TestReport(unittest.TestCase):
    def test_sort_findings(self):
        result = sort_findings([finding("Low"), finding("Critical"), finding("Medium")])
        self.assertEqual([f.severity for f in result], ["Critical", "Medium", "Low"])

    def test_markdown_finding(self):
        md = to_markdown(HOSTS, [finding("High")])
        self.assertIn("## Summary", md)
        self.assertIn("### [High] High title — 10.0.0.1:21", md)
        self.assertIn("**Fix:** do this", md)
        self.assertIn("vsftpd", md)

    def test_table(self):
        table = format_table(HOSTS)
        self.assertIn("PORT", table)
        self.assertIn("vsftpd", table)

    def test_json(self):
        data = json.loads(to_json(HOSTS, [finding("Low")]))
        self.assertEqual(data["hosts"][0]["ports"][0]["product"], "vsftpd")
        self.assertEqual(data["findings"][0]["severity"], "Low")
        self.assertIn("scanned_at", data)


if __name__ == "__main__":
    unittest.main()
