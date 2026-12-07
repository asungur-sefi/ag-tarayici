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

    def test_bad_output_folder_fails_before_scan(self):
        self.assertEqual(run(["127.0.0.1", "-p", "1", "-o", os.path.join("no_such_dir_x", "r")]), 2)

    def test_compare_bad_file(self):
        with tempfile.TemporaryDirectory() as d:
            bad = os.path.join(d, "old.json")
            with open(bad, "w") as f:
                f.write("not json")
            self.assertEqual(run(["127.0.0.1", "-p", "1", "--compare", bad]), 2)
            self.assertEqual(run(["127.0.0.1", "-p", "1", "--compare", os.path.join(d, "missing.json")]), 2)

    def test_compare_wrong_shape(self):
        with tempfile.TemporaryDirectory() as d:
            for i, data in enumerate([[], {"hosts": [1]}, {"hosts": [{"ports": [{}]}]}, {"hosts": [{"ip": "x", "ports": [2]}]}]):
                with self.subTest(data=data):
                    path = os.path.join(d, f"old{i}.json")
                    with open(path, "w") as f:
                        json.dump(data, f)
                    self.assertEqual(run(["127.0.0.1", "-p", "1", "--compare", path]), 2)

    def test_bad_threads_or_timeout(self):
        for args in (["--threads", "0"], ["--timeout", "0"], ["--timeout", "-1"]):
            with self.subTest(args=args):
                self.assertEqual(run(["127.0.0.1", "-p", "1"] + args), 2)

    def test_compare_new_port_finding(self):
        port = start_server(lambda c: c.sendall(b"220 (vsFTPd 2.3.4)\r\n"))
        with tempfile.TemporaryDirectory() as d:
            old, out = os.path.join(d, "old.json"), os.path.join(d, "r")
            with open(old, "w") as f:
                json.dump({"hosts": [{"ip": "127.0.0.1", "ports": []}]}, f)
            self.assertEqual(run(["127.0.0.1", "-p", str(port), "--compare", old, "-o", out]), 0)
            with open(out + ".json", encoding="utf-8") as f:
                ids = {f["check_id"] for f in json.load(f)["findings"]}
            self.assertIn("new-port", ids)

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

    def test_findings_in_report(self):
        def redis(conn):  # answers +PONG to anything, like an open Redis answers PING
            while conn.recv(1024):
                conn.sendall(b"+PONG\r\n")
        port = start_server(redis)
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "r")
            self.assertEqual(run(["127.0.0.1", "-p", str(port), "--timeout", "1", "-o", out]), 0)
            with open(out + ".json", encoding="utf-8") as f:
                ids = {f["check_id"] for f in json.load(f)["findings"]}
            self.assertIn("redis-noauth", ids)
            with open(out + ".md", encoding="utf-8") as f:
                self.assertIn("[Critical]", f.read())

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
