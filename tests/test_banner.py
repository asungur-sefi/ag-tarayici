import time
import unittest
from unittest import mock

from agtarayici import banner
from agtarayici.banner import grab_banner, parse_banner
from tests.helpers import start_server

CASES = [
    ("SSH-2.0-OpenSSH_4.7p1 Debian-8ubuntu1", 22, ("ssh", "OpenSSH", "4.7p1")),
    ("220 (vsFTPd 2.3.4)", 21, ("ftp", "vsftpd", "2.3.4")),
    ("220 ProFTPD 1.3.1 Server (Debian)", 2121, ("ftp", "ProFTPD", "1.3.1")),
    ("HTTP/1.1 200 OK\r\nServer: Apache/2.2.8 (Ubuntu) DAV/2\r\n", 80, ("http", "Apache httpd", "2.2.8")),
    ("HTTP/1.1 200 OK\r\nServer: Apache-Coyote/1.1\r\n", 8180, ("http", "Apache Tomcat", "")),
    ("HTTP/1.1 200 OK\r\nServer: nginx\r\n", 8080, ("http", "nginx", "")),
    ("HTTP/1.1 200 OK\r\nServer: nginx\r\n", 443, ("https", "nginx", "")),
    ("HTTP/1.1 200 OK\r\nServer: Microsoft-IIS/10.0\r\n", 80, ("http", "Microsoft IIS", "10.0")),
    ("220 metasploitable.localdomain ESMTP Postfix (Ubuntu)", 25, ("smtp", "Postfix", "")),
    ("J\x00\x00\x00\n5.0.51a-3ubuntu5\x00", 3306, ("mysql", "MySQL", "5.0.51a")),
    ("+PONG", 6379, ("redis", "Redis", "")),
    (":irc.Metasploitable.LAN NOTICE AUTH :*** Looking up your hostname...", 6697, ("irc", "", "")),
    ("HTTP/1.0 200 OK\r\nContent-Length: 84\r\n\r\nIt looks like you are trying to access MongoDB over HTTP on the native driver port.",
     27017, ("mongodb", "MongoDB", "")),
    ("", 6379, ("redis", "", "")),
    ("", 54321, ("", "", "")),
]

TIMEOUT = 0.5


class TestParse(unittest.TestCase):
    def test_parse(self):
        for text, port, expected in CASES:
            with self.subTest(text=text):
                self.assertEqual(parse_banner(text, port), expected)


class TestGrab(unittest.TestCase):
    def test_grab_speaks_first(self):
        port = start_server(lambda c: c.sendall(b"220 (vsFTPd 2.3.4)\r\n"))
        self.assertIn("220 (vsFTPd 2.3.4)", grab_banner("127.0.0.1", port, TIMEOUT))

    def test_grab_http(self):
        def http(conn):
            if conn.recv(1024).startswith(b"HEAD / HTTP/1.0"):
                conn.sendall(b"HTTP/1.0 200 OK\r\nServer: TestSrv/1.0\r\n\r\n")
        port = start_server(http)
        self.assertIn("Server: TestSrv/1.0", grab_banner("127.0.0.1", port, TIMEOUT))

    def test_grab_slow_ftp_greeting(self):
        # ProFTPD on Metasploitable waits ~10 s before "220", much longer than the connect timeout
        def slow(conn):
            time.sleep(TIMEOUT * 3)
            conn.sendall(b"220 ProFTPD 1.3.1 Server (Debian)\r\n")
        port = start_server(slow)
        with mock.patch.object(banner, "FTP_PORTS", {port}):
            self.assertIn("ProFTPD 1.3.1", grab_banner("127.0.0.1", port, TIMEOUT))

    def test_grab_silent_server(self):
        port = start_server(lambda c: time.sleep(5))
        start = time.monotonic()
        self.assertEqual(grab_banner("127.0.0.1", port, TIMEOUT), "")
        self.assertLess(time.monotonic() - start, TIMEOUT * 3)

    def test_grab_binary(self):
        port = start_server(lambda c: c.sendall(b"J\x00\x00\x00\n5.0.51a-3ubuntu5\x00\xff\xfe"))
        self.assertIn("5.0.51a", grab_banner("127.0.0.1", port, TIMEOUT))

    def test_grab_closed_port(self):
        self.assertEqual(grab_banner("127.0.0.1", 1, TIMEOUT), "")


if __name__ == "__main__":
    unittest.main()
