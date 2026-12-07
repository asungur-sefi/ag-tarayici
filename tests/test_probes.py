import unittest
from unittest import mock

from agtarayici import probes
from agtarayici.models import Port
from tests.helpers import start_http, start_server

IP = "127.0.0.1"
T = 0.5

# Real answers from Metasploitable 2
DNS_ANSWER = (b"\x00>\x124\x85\x00\x00\x01\x00\x01\x00\x01\x00\x00\x07version\x04bind\x00\x00\x10\x00\x03"
              b"\xc0\x0c\x00\x10\x00\x03\x00\x00\x00\x00\x00\x06\x059.4.2\xc0\x0c\x00\x02\x00\x03\x00\x00\x00\x00\x00\x02\xc0\x0c")
SMB_SETUP_ANSWER = b"\x00\x00\x00\x40\xffSMBs" + b"\x00" * 30 + b"\x03\xff\x00\x00\x00\x01\x00#\x00Unix\x00Samba 3.0.20-Debian\x00WORKGROUP\x00"
IRC_ANSWER = (b":irc.Metasploitable.LAN 001 agt :Welcome to the TestIRC IRC Network\r\n"
              b":irc.Metasploitable.LAN 002 agt :Your host is irc.Metasploitable.LAN, running version Unreal3.2.8.1\r\n")


def answer_after_request(*answers):
    """Fake server: for every message it receives, send the next answer."""
    def handler(conn):
        for answer in answers:
            conn.recv(4096)
            conn.sendall(answer)
    return start_server(handler)


class TestProbes(unittest.TestCase):
    def test_dns_version_bind(self):
        port = answer_after_request(DNS_ANSWER)
        self.assertEqual(probes.probe_dns(IP, port, T), ("ISC BIND", "9.4.2"))

    def test_dns_hidden_version(self):
        hidden = DNS_ANSWER.replace(b"\x00\x06\x059.4.2", b"\x00\x05\x04none")
        self.assertIsNone(probes.probe_dns(IP, answer_after_request(hidden), T))

    def test_samba(self):
        port = answer_after_request(b"\x00\x00\x00\x04\xffSMBr", SMB_SETUP_ANSWER)
        self.assertEqual(probes.probe_smb(IP, port, T), ("Samba", "3.0.20-Debian"))

    def test_tomcat_404_page(self):
        port = start_http({"/agtarayici-404": (404, "<h3>Apache Tomcat/5.5</h3>")})
        self.assertEqual(probes.probe_tomcat(IP, port, T), ("Apache Tomcat", "5.5"))

    def test_unrealircd(self):
        def handler(conn):
            conn.sendall(b":irc.Metasploitable.LAN NOTICE AUTH :*** Looking up your hostname...\r\n")
            conn.recv(4096)
            conn.sendall(IRC_ANSWER)
        self.assertEqual(probes.probe_irc(IP, start_server(handler), T), ("UnrealIRCd", "3.2.8.1"))

    def test_unrealircd_throttled_then_retry(self):
        # UnrealIRCd refuses a 4th connection from one IP within 60 s; the scan already used them
        calls = []
        def handler(conn):
            calls.append(1)
            if len(calls) == 1:
                conn.sendall(b"ERROR :Closing Link: [10.0.0.1] (Throttled: Reconnecting too fast)\r\n")
                return
            conn.recv(4096)
            conn.sendall(IRC_ANSWER)
        with mock.patch.object(probes, "THROTTLE_WAIT", 0.1):
            self.assertEqual(probes.probe_irc(IP, start_server(handler), T), ("UnrealIRCd", "3.2.8.1"))
        self.assertEqual(len(calls), 2)

    def test_probe_version(self):
        port = answer_after_request(DNS_ANSWER)
        self.assertEqual(probes.probe_version(IP, Port(port, service="dns"), T), ("ISC BIND", "9.4.2"))
        self.assertIsNone(probes.probe_version(IP, Port(port, service="dns", version="1.0"), T))  # already known
        self.assertIsNone(probes.probe_version(IP, Port(port, service="vnc"), T))  # no probe for it
        self.assertIsNone(probes.probe_version(IP, Port(1, service="smb"), T))  # closed port: no crash

    def test_wrong_answers_give_none(self):
        port = answer_after_request(b"garbage", b"more garbage")
        for probe in (probes.probe_dns, probes.probe_smb, probes.probe_irc):
            with self.subTest(probe=probe.__name__), mock.patch.object(probes, "IRC_WAIT", 1):
                self.assertIsNone(probe(IP, port, T))


if __name__ == "__main__":
    unittest.main()
