import threading
import time


class Blocker:
    """Decision engine: bloom filter for known bad IPs + leaky bucket for rate.
    Records every decision into stats."""

    def __init__(self, bloom, bucket, stats):
        self.bloom = bloom
        self.bucket = bucket
        self.stats = stats
        self._block_log: list[tuple[float, str, str]] = []
        self._lock = threading.Lock()

    def evaluate(self, src_ip: str) -> tuple[bool, str]:
        if src_ip in self.bloom:
            self._record(src_ip, "bloom_hit")
            return False, "bloom_hit"
        if not self.bucket.add(src_ip):
            self.bloom.add(src_ip)
            self._record(src_ip, "bucket_overflow")
            return False, "bucket_overflow"
        with self._lock:
            self.stats["allowed"] += 1
        return True, "ok"

    def _record(self, ip: str, reason: str) -> None:
        with self._lock:
            self.stats["blocked"] += 1
            self.stats["block_reasons"][reason] = self.stats["block_reasons"].get(reason, 0) + 1
            self._block_log.append((time.time(), ip, reason))
            if len(self._block_log) > 200:
                self._block_log = self._block_log[-200:]

    def recent_blocks(self, n: int = 20):
        with self._lock:
            return list(reversed(self._block_log[-n:]))
