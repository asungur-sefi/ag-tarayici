import socket
import threading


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
