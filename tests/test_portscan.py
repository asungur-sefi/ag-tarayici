import socket
import unittest

from agtarayici.portscan import DEFAULT_TIMEOUT, scan_port, scan_ports


def listening_socket():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    return srv, srv.getsockname()[1]


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class TestPortScan(unittest.TestCase):
    def test_open(self):
        srv, port = listening_socket()
        self.addCleanup(srv.close)
        self.assertEqual(scan_port("127.0.0.1", port, DEFAULT_TIMEOUT), "open")

    def test_closed_with_default_timeout(self):
        # Windows answers "refused" after ~2 s; the default must wait long enough.
        self.assertEqual(scan_port("127.0.0.1", free_port(), DEFAULT_TIMEOUT), "closed")

    def test_scan_ports_sorted(self):
        srv, open_port = listening_socket()
        self.addCleanup(srv.close)
        closed_port = free_port()
        result = scan_ports("127.0.0.1", [max(open_port, closed_port), min(open_port, closed_port)],
                            DEFAULT_TIMEOUT, threads=10)
        self.assertEqual([p.number for p in result], sorted([open_port, closed_port]))
        states = {p.number: p.state for p in result}
        self.assertEqual(states, {open_port: "open", closed_port: "closed"})


if __name__ == "__main__":
    unittest.main()
