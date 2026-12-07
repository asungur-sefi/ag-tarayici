import contextlib
import io
import unittest
from unittest import mock

from agtarayici import checks
from agtarayici.checks import check_open_shell, check_risky_port, check_telnet, check_version_disclosure, run_checks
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
        for number, severity in [(512, "High"), (513, "High"), (514, "High"), (3632, "High"), (2049, "Medium")]:
            with self.subTest(port=number):
                self.assertEqual(check_risky_port(IP, Port(number), T).severity, severity)

    def test_open_shell(self):
        for banner in ["root@metasploitable:/# ", "www-data@web:~$ ", "sh-4.2# ", "[root@centos ~]# ",
                       "Microsoft Windows [Version 10.0.19045]\r\n\r\nC:\\Windows\\system32>"]:
            with self.subTest(banner=banner):
                f = check_open_shell(IP, Port(1524, banner=banner), T)
                self.assertEqual((f.check_id, f.severity), ("open-shell", "Critical"))
        for banner in ["", "220 (vsFTPd 2.3.4)\r\n", "SSH-2.0-OpenSSH_4.7p1\n", "# comment line\nmore"]:
            with self.subTest(banner=banner):
                self.assertIsNone(check_open_shell(IP, Port(1524, banner=banner), T))
        host = Host(IP, ports=[Port(1524, banner="root@metasploitable:/# ")])
        self.assertIn("open-shell", {f.check_id for f in run_checks(host, T)})  # listed in CHECKS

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
