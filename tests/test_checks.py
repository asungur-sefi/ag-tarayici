import contextlib
import io
import unittest
from unittest import mock

from agtarayici import checks
from agtarayici.checks import check_risky_port, check_telnet, check_version_disclosure, run_checks
from agtarayici.models import Host, Port

IP = "127.0.0.1"
T = 0.5


class TestPortChecks(unittest.TestCase):
    def test_telnet(self):
        f = check_telnet(IP, Port(23, service="telnet"), T)
        self.assertEqual((f.check_id, f.severity), ("telnet-open", "High"))
        self.assertIsNone(check_telnet(IP, Port(22, service="ssh"), T))

    def test_risky_port(self):
        f = check_risky_port(IP, Port(3389), T)
        self.assertEqual((f.check_id, f.severity), ("risky-port", "Medium"))
        self.assertIn("RDP", f.title)
        dev = check_risky_port(IP, Port(8080), T)
        self.assertEqual((dev.check_id, dev.severity), ("risky-port", "Info"))
        self.assertIsNone(check_risky_port(IP, Port(22), T))

    def test_version_disclosure(self):
        f = check_version_disclosure(IP, Port(21, product="vsftpd", version="2.3.4"), T)
        self.assertEqual((f.check_id, f.severity), ("version-disclosure", "Low"))
        self.assertIn("vsftpd 2.3.4", f.title)
        self.assertIsNone(check_version_disclosure(IP, Port(21, product="vsftpd"), T))

    def test_run_checks_survives_a_broken_check(self):
        def broken(ip, port, timeout):
            raise RuntimeError("bug in a check")
        host = Host(IP, ports=[Port(23, service="telnet")])
        with mock.patch.object(checks, "CHECKS", [broken, check_telnet]), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            ids = [f.check_id for f in run_checks(host, T)]
        self.assertEqual(ids, ["telnet-open"])
        self.assertIn("broken", err.getvalue())

    def test_run_checks(self):
        host = Host(IP, ports=[Port(23, service="telnet"), Port(3389, service="rdp")])
        ids = {f.check_id for f in run_checks(host, T)}
        self.assertTrue({"telnet-open", "risky-port"} <= ids)


if __name__ == "__main__":
    unittest.main()
