import os
import socket
import ssl
import unittest
import warnings

from agtarayici.checks import (check_http_default, check_http_dirlist, check_http_headers, check_tls_cert,
                               check_tls_old, classify_cert_error)
from agtarayici.models import Port
from tests.helpers import start_http, start_server

IP = "127.0.0.1"
T = 1.0
FIX = os.path.join(os.path.dirname(__file__), "fixtures")
SAFE_HEADERS = {"X-Frame-Options": "DENY", "Content-Security-Policy": "default-src 'self'",
                "X-Content-Type-Options": "nosniff"}


def tls_server(old: bool) -> int:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(os.path.join(FIX, "selfsigned.pem"), os.path.join(FIX, "selfsigned.key"))
    if old:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx.minimum_version = ssl.TLSVersion.TLSv1
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    else:  # some systems (Kali) allow TLS 1.0 by default, so say "modern" explicitly
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    def handler(conn):
        with ctx.wrap_socket(conn, server_side=True) as tls:
            tls.recv(1)
    return start_server(handler)


def old_tls_works(port: int) -> bool:
    """Can this machine do a TLS 1.0/1.1 handshake at all? (Some Linux builds turn it off.)"""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        ctx.minimum_version, ctx.maximum_version = ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1
    try:
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
        with socket.create_connection((IP, port), timeout=T) as raw, ctx.wrap_socket(raw):
            return True
    except (OSError, ValueError):
        return False


class TestHttpChecks(unittest.TestCase):
    def test_dirlist(self):
        port = start_http({"/": (200, "<title>Index of /</title>")})
        f = check_http_dirlist(IP, Port(port, service="http"), T)
        self.assertEqual((f.check_id, f.severity), ("http-dirlist", "Medium"))

    def test_default_page(self):
        port = start_http({"/": (200, "<html><body><h1>It works!</h1></body></html>")})
        f = check_http_default(IP, Port(port, service="http"), T)
        self.assertEqual((f.check_id, f.severity), ("http-default", "Low"))

    def test_tomcat_default_page(self):
        # Tomcat 5.5 (Metasploitable 2) and Tomcat 7+ word it differently
        for text in ["If you're seeing this page via a web browser, it means you've setup Tomcat successfully.",
                     "If you're seeing this, you've successfully installed Tomcat. Congratulations!"]:
            with self.subTest(text=text):
                port = start_http({"/": (200, f"<html><body><p>{text}</p></body></html>")})
                self.assertIsNotNone(check_http_default(IP, Port(port, service="http"), T))

    def test_normal_page_no_findings(self):
        port = start_http({"/": (200, "<h1>My shop</h1>")}, SAFE_HEADERS)
        p = Port(port, service="http")
        for check in (check_http_dirlist, check_http_default, check_http_headers):
            with self.subTest(check=check.__name__):
                self.assertIsNone(check(IP, p, T))

    def test_missing_headers(self):
        port = start_http({"/": (200, "hello")})
        f = check_http_headers(IP, Port(port, service="http"), T)
        self.assertEqual((f.check_id, f.severity), ("http-headers", "Low"))
        self.assertIn("content-security-policy", f.detail)

    def test_not_web_service_skipped(self):
        port = start_http({"/": (200, "<title>Index of /</title>")})
        self.assertIsNone(check_http_dirlist(IP, Port(port, service="ssh"), T))


class TestTlsChecks(unittest.TestCase):
    def test_classify(self):
        self.assertEqual(classify_cert_error("certificate has expired"), "expired")
        self.assertEqual(classify_cert_error("self-signed certificate"), "self-signed")
        self.assertEqual(classify_cert_error("self signed certificate in certificate chain"), "self-signed")
        self.assertEqual(classify_cert_error("unable to get local issuer certificate"), "untrusted")
        self.assertIsNone(classify_cert_error("something else"))

    def test_self_signed(self):
        port = tls_server(old=False)
        f = check_tls_cert(IP, Port(port, service="https"), T)
        self.assertEqual((f.check_id, f.severity), ("tls-cert", "Medium"))
        self.assertIn("self-signed", f.title)

    def test_modern_tls_ok(self):
        f = check_tls_old(IP, Port(tls_server(old=False), service="https"), T)
        self.assertTrue(f is None or f.severity == "Info")  # Info = this computer cannot test old TLS

    def test_old_tls_found(self):
        port = tls_server(old=True)
        if not old_tls_works(port):
            self.skipTest("this computer's OpenSSL cannot speak TLS 1.0/1.1")
        f = check_tls_old(IP, Port(tls_server(old=True), service="https"), T)
        self.assertEqual((f.check_id, f.severity), ("tls-old", "Medium"))

    def test_plain_port_skipped(self):
        self.assertIsNone(check_tls_cert(IP, Port(22, service="ssh"), T))


if __name__ == "__main__":
    unittest.main()
