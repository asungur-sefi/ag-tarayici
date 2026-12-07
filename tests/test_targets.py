import unittest

from agtarayici.targets import TOP_PORTS, needs_permission, parse_ports, parse_targets


class TestTargets(unittest.TestCase):
    def test_single_ip(self):
        self.assertEqual(parse_targets("192.168.56.101"), ["192.168.56.101"])

    def test_cidr(self):
        self.assertEqual(parse_targets("192.168.56.0/30"), ["192.168.56.1", "192.168.56.2"])

    def test_cidr_32(self):
        self.assertEqual(parse_targets("10.0.0.5/32"), ["10.0.0.5"])

    def test_bad_target(self):
        with self.assertRaises(ValueError):
            parse_targets("999.1.1.1")

    def test_too_big(self):
        with self.assertRaises(ValueError):
            parse_targets("10.0.0.0/8")

    def test_permission(self):
        self.assertFalse(needs_permission(["192.168.1.5", "10.0.0.1", "127.0.0.1"]))
        self.assertTrue(needs_permission(["192.168.1.5", "8.8.8.8"]))


class TestPorts(unittest.TestCase):
    def test_ports(self):
        self.assertEqual(parse_ports("80,22,8000-8002,22"), [22, 80, 8000, 8001, 8002])

    def test_bad_ports(self):
        for bad in ("0", "70000", "abc", "90-80", ""):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                parse_ports(bad)

    def test_top_ports(self):
        self.assertGreaterEqual(len(TOP_PORTS), 100)
        self.assertEqual(len(TOP_PORTS), len(set(TOP_PORTS)))
        self.assertTrue({21, 22, 23, 80, 443, 6379, 2375, 9200} <= set(TOP_PORTS))


if __name__ == "__main__":
    unittest.main()
