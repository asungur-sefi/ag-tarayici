import unittest

from agtarayici.checks import check_docker_api, check_elastic_noauth, check_ftp_anon, check_redis_noauth
from agtarayici.models import Port
from tests.helpers import start_http, start_server

IP = "127.0.0.1"
T = 1.0


def fake_ftp(pass_reply: bytes):
    def handler(conn):
        conn.sendall(b"220 hi\r\n")
        conn.recv(1024)  # USER anonymous
        conn.sendall(b"331 send password\r\n")
        conn.recv(1024)  # PASS ...
        conn.sendall(pass_reply)
        if conn.recv(1024).startswith(b"QUIT"):
            conn.sendall(b"221 bye\r\n")
    return start_server(handler)


def fake_redis(reply: bytes):
    def handler(conn):
        if conn.recv(1024).startswith(b"PING"):
            conn.sendall(reply)
    return start_server(handler)


class TestAuthChecks(unittest.TestCase):
    def test_ftp_anon_allowed(self):
        port = fake_ftp(b"230 welcome\r\n")
        f = check_ftp_anon(IP, Port(port, service="ftp"), T)
        self.assertEqual((f.check_id, f.severity), ("ftp-anon", "High"))

    def test_ftp_anon_denied(self):
        port = fake_ftp(b"530 login incorrect\r\n")
        self.assertIsNone(check_ftp_anon(IP, Port(port, service="ftp"), T))

    def test_ftp_non_utf8_greeting(self):
        def handler(conn):  # Turkish greeting in cp1254, not UTF-8; then the server hangs up
            conn.sendall(b"220 Ho\xfe geldiniz FTP\r\n")
        port = start_server(handler)
        self.assertIsNone(check_ftp_anon(IP, Port(port, service="ftp"), T))

    def test_redis_noauth(self):
        port = fake_redis(b"+PONG\r\n")
        f = check_redis_noauth(IP, Port(port, service="redis"), T)
        self.assertEqual((f.check_id, f.severity), ("redis-noauth", "Critical"))

    def test_redis_with_password(self):
        port = fake_redis(b"-NOAUTH Authentication required.\r\n")
        self.assertIsNone(check_redis_noauth(IP, Port(port, service="redis"), T))

    def test_docker_api(self):
        port = start_http({"/version": (200, '{"ApiVersion":"1.41"}')})
        f = check_docker_api(IP, Port(port, service="docker"), T)
        self.assertEqual((f.check_id, f.severity), ("docker-api", "Critical"))

    def test_elastic_noauth(self):
        port = start_http({"/": (200, '{"cluster_name":"prod"}')})
        f = check_elastic_noauth(IP, Port(port, service="elasticsearch"), T)
        self.assertEqual((f.check_id, f.severity), ("elastic-noauth", "High"))

    def test_elastic_with_auth(self):
        port = start_http({"/": (401, "unauthorized")})
        self.assertIsNone(check_elastic_noauth(IP, Port(port, service="elasticsearch"), T))

    def test_wrong_service_is_skipped(self):
        port = fake_redis(b"+PONG\r\n")
        self.assertIsNone(check_redis_noauth(IP, Port(port, service="http"), T))

    def test_closed_port_no_error(self):
        for check, service in ((check_ftp_anon, "ftp"), (check_redis_noauth, "redis"),
                               (check_docker_api, "docker"), (check_elastic_noauth, "elasticsearch")):
            with self.subTest(check=check.__name__):
                self.assertIsNone(check(IP, Port(1, service=service), 0.3))


if __name__ == "__main__":
    unittest.main()
