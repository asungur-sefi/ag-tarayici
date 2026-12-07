import unittest
from unittest import mock

from agtarayici import discovery
from agtarayici.discovery import guess_os, is_alive, parse_arp, parse_ttl
from agtarayici.portscan import DEFAULT_TIMEOUT

WIN_ARP = """Arabirim: 192.168.1.10 --- 0x5
  İnternet Adresi       Fiziksel Adres        Tür
  192.168.1.1           a4-2b-b0-11-22-33     dinamik
  192.168.1.255         ff-ff-ff-ff-ff-ff     statik
  224.0.0.22            01-00-5e-00-00-16     statik"""
LINUX_ARP = "? (192.168.56.101) at 08:00:27:aa:bb:cc [ether] on eth0"


class TestDiscovery(unittest.TestCase):
    def test_parse_arp(self):
        self.assertEqual(parse_arp(WIN_ARP), {"192.168.1.1"})
        self.assertEqual(parse_arp(LINUX_ARP), {"192.168.56.101"})

    def test_parse_ttl(self):
        self.assertEqual(parse_ttl("192.168.1.1 yanıtı: bayt=32 süre<1ms TTL=64"), 64)
        self.assertEqual(parse_ttl("64 bytes from 10.0.0.1: icmp_seq=1 ttl=127 time=0.4 ms"), 127)
        self.assertIsNone(parse_ttl("Request timed out."))

    def test_guess_os(self):
        self.assertEqual(guess_os(64, ["SSH-2.0-OpenSSH_4.7p1 Debian-8ubuntu1"]), "Linux (Ubuntu)")
        self.assertEqual(guess_os(None, ["Server: Microsoft-IIS/10.0"]), "Windows")
        self.assertEqual(guess_os(128, []), "Windows")
        self.assertEqual(guess_os(63, []), "Linux/Unix")
        self.assertEqual(guess_os(250, []), "Network device")
        self.assertEqual(guess_os(None, []), "Unknown")

    def test_is_alive_localhost(self):
        self.assertTrue(is_alive("127.0.0.1", DEFAULT_TIMEOUT))

    def test_arp_falls_back_to_ip_neigh(self):
        # Kali/Ubuntu without net-tools have no "arp" command, only "ip neigh"
        outputs = {"arp": "", "ip": "192.168.56.101 dev eth0 lladdr 08:00:27:aa:bb:cc REACHABLE"}
        with mock.patch.object(discovery, "is_alive", return_value=False),              mock.patch.object(discovery, "_run", side_effect=lambda cmd, t: outputs[cmd[0]]):
            self.assertEqual(discovery.discover(["192.168.56.101", "192.168.56.102"], 0.1, 2), ["192.168.56.101"])


if __name__ == "__main__":
    unittest.main()
