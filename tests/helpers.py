import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def start_http(pages: dict, headers: dict | None = None) -> int:
    """Tiny web server: pages maps path -> (status, body). Returns the port."""
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            status, body = pages.get(self.path, (404, "not found"))
            self.send_response(status)
            for name, value in (headers or {}).items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body.encode())

        def log_message(self, *args):  # keep test output clean
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv.server_address[1]


def start_server(handler) -> int:
    """Listen on 127.0.0.1 in a background thread; give every connection to handler(conn).
    Returns the port. Daemon threads die when the tests end."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()

    def serve(conn):
        with conn:
            try:
                handler(conn)
            except OSError:
                pass

    def loop():
        while True:
            conn, _ = srv.accept()
            threading.Thread(target=serve, args=(conn,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return srv.getsockname()[1]
