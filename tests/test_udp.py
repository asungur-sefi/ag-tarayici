import struct
import unittest

from agtarayici.udp import SNMP_GET_SYSDESCR, build_dns_query, parse_dns_recursion, parse_snmp_response, scan_udp

OID = bytes.fromhex("2b06010201010100")


class TestSnmp(unittest.TestCase):
    def test_request_shape(self):
        self.assertEqual(len(SNMP_GET_SYSDESCR), 40)
        self.assertIn(b"public", SNMP_GET_SYSDESCR)

    def test_parse_short(self):
        self.assertEqual(parse_snmp_response(b"\x30\x2b..." + OID + b"\x04\x05Linux"), "Linux")

    def test_parse_long_length(self):
        text = "Linux metasploitable 2.6.24-16-server #1 SMP " + "x" * 100
        data = OID + b"\x04\x81" + bytes([len(text)]) + text.encode()
        self.assertEqual(parse_snmp_response(data), text)

    def test_parse_junk(self):
        self.assertIsNone(parse_snmp_response(b"\x00\x01\x02 random"))


class TestDns(unittest.TestCase):
    def test_query(self):
        q = build_dns_query()
        self.assertEqual(len(q), 29)
        self.assertEqual(q[:4], b"\x12\x34\x01\x00")

    def answer(self, txid, flags, ancount):
        return struct.pack(">HHHHHH", txid, flags, 1, ancount, 0, 0) + b"rest"

    def test_recursion_yes(self):
        self.assertTrue(parse_dns_recursion(self.answer(0x1234, 0x8180, 1), 0x1234))

    def test_recursion_not_available(self):
        self.assertFalse(parse_dns_recursion(self.answer(0x1234, 0x8100, 1), 0x1234))

    def test_recursion_servfail_in_offline_lab(self):
        # a recursive server with no internet: RA set, SERVFAIL (rcode 2), no answers
        self.assertTrue(parse_dns_recursion(self.answer(0x1234, 0x8182, 0), 0x1234))

    def test_recursion_refused(self):
        self.assertFalse(parse_dns_recursion(self.answer(0x1234, 0x8185, 0), 0x1234))

    def test_wrong_txid(self):
        self.assertFalse(parse_dns_recursion(self.answer(0x9999, 0x8180, 1), 0x1234))

    def test_short_packet(self):
        self.assertFalse(parse_dns_recursion(b"\x12\x34", 0x1234))


class TestScanUdp(unittest.TestCase):
    def test_nothing_listening(self):
        self.assertEqual(scan_udp("127.0.0.1", 0.5), ([], []))


if __name__ == "__main__":
    unittest.main()
