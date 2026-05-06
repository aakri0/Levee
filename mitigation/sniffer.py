import threading
import time
from collections import deque

from scapy.all import sniff, IP, TCP, UDP, ICMP


class PacketSniffer(threading.Thread):
    """Observability-only: counts packets/sec and protocol breakdown on the
    mitigation interface. Does not enforce — enforcement happens in the
    TCP proxy (proxy.py) which calls Blocker.evaluate()."""

    def __init__(self, iface: str, stats: dict, stats_lock: threading.Lock):
        super().__init__(daemon=True)
        self.iface = iface
        self.stats = stats
        self.lock = stats_lock
        self._window: deque[float] = deque()
        self._stop = threading.Event()

    def _on_pkt(self, pkt):
        if IP not in pkt:
            return
        now = time.monotonic()
        proto = "OTHER"
        if TCP in pkt:
            proto = "TCP"
        elif UDP in pkt:
            proto = "UDP"
        elif ICMP in pkt:
            proto = "ICMP"
        with self.lock:
            self.stats["packets_total"] += 1
            self.stats["proto_counts"][proto] = self.stats["proto_counts"].get(proto, 0) + 1
            self._window.append(now)
            cutoff = now - 1.0
            while self._window and self._window[0] < cutoff:
                self._window.popleft()
            self.stats["packets_per_sec"] = len(self._window)

    def run(self):
        sniff(iface=self.iface, prn=self._on_pkt, store=False,
              stop_filter=lambda _: self._stop.is_set())

    def stop(self):
        self._stop.set()
