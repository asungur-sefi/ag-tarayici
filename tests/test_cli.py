import contextlib
import io
import json
import os
import tempfile
import unittest

from agtarayici.__main__ import main
from tests.helpers import start_server


def run(args):
    """Run main() without printing to the test output."""
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        return main(args)


class TestCli(unittest.TestCase):
    def test_permission_block(self):
        self.assertEqual(run(["8.8.8.8"]), 2)  # returns before any network traffic

    def test_bad_target(self):
        self.assertEqual(run(["999.1.1.1"]), 2)

    def test_bad_ports(self):
        self.assertEqual(run(["127.0.0.1", "-p", "0"]), 2)

    def test_all_ports_and_ports_conflict(self):
        self.assertEqual(run(["127.0.0.1", "--all-ports", "-p", "80"]), 2)

    def test_cidr_localhost(self):
        port = start_server(lambda c: c.sendall(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3\r\n"))
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "r")
            self.assertEqual(run(["127.0.0.1/32", "-p", str(port), "-o", out]), 0)
            with open(out + ".json", encoding="utf-8") as f:
                host = json.load(f)["hosts"][0]
            self.assertEqual(host["os_guess"], "Linux (Ubuntu)")

    def test_end_to_end(self):
        port = start_server(lambda c: c.sendall(b"220 (vsFTPd 2.3.4)\r\n"))
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "r")
            self.assertEqual(run(["127.0.0.1", "-p", str(port), "-o", out]), 0)
            with open(out + ".json", encoding="utf-8") as f:
                data = json.load(f)
            p = data["hosts"][0]["ports"][0]
            self.assertEqual((p["number"], p["state"], p["product"]), (port, "open", "vsftpd"))
            with open(out + ".md", encoding="utf-8") as f:
                self.assertIn("## Summary", f.read())


if __name__ == "__main__":
    unittest.main()
