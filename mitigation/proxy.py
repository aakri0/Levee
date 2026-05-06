import socket
import threading


class TCPProxy(threading.Thread):
    """Listens on listen_port. For every accepted connection, asks the
    blocker if the source IP is allowed. If so, opens a connection to
    target and shuttles bytes both ways. Otherwise closes immediately."""

    def __init__(self, listen_port: int, target_host: str, target_port: int, blocker):
        super().__init__(daemon=True)
        self.listen_port = listen_port
        self.target_host = target_host
        self.target_port = target_port
        self.blocker = blocker

    def run(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("0.0.0.0", self.listen_port))
        srv.listen(128)
        while True:
            client, addr = srv.accept()
            threading.Thread(target=self._handle, args=(client, addr), daemon=True).start()

    def _handle(self, client: socket.socket, addr):
        src_ip = addr[0]
        allowed, _ = self.blocker.evaluate(src_ip)
        if not allowed:
            try:
                client.close()
            except OSError:
                pass
            return
        try:
            upstream = socket.create_connection((self.target_host, self.target_port), timeout=5)
        except OSError:
            client.close()
            return
        self._pipe_pair(client, upstream)

    @staticmethod
    def _pipe_pair(a: socket.socket, b: socket.socket):
        def pipe(src, dst):
            try:
                while True:
                    data = src.recv(4096)
                    if not data:
                        break
                    dst.sendall(data)
            except OSError:
                pass
            finally:
                for s in (src, dst):
                    try:
                        s.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                    try:
                        s.close()
                    except OSError:
                        pass
        threading.Thread(target=pipe, args=(a, b), daemon=True).start()
        threading.Thread(target=pipe, args=(b, a), daemon=True).start()
