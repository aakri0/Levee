import threading
import time


class Blocker:
    """Decision engine: bloom filter for known bad IPs + leaky bucket for rate.
    Records every decision into stats."""

    def __init__(self, bloom, bucket, stats, allowlist=None, block_ttl=60.0):
        self.bloom = bloom
        self.bucket = bucket
        self.stats = stats
        self.allowlist = set(allowlist or ())
        self.manual_blocks: set[str] = set()
        self.block_ttl = block_ttl
        self._blocks: dict[str, float] = {}   # ip -> wall-clock expiry time
        self._block_log: list[tuple[float, str, str]] = []
        self._lock = threading.Lock()

    def block(self, ip: str) -> None:
        self.manual_blocks.add(ip)

    def unblock(self, ip: str) -> bool:
        """Remove a manual block. Returns True if the IP was manually blocked.
        Automatic (bucket-overflow) blocks expire on their own TTL instead."""
        if ip in self.manual_blocks:
            self.manual_blocks.discard(ip)
            return True
        return False

    def allow(self, ip: str) -> None:
        self.allowlist.add(ip)

    def unallow(self, ip: str) -> bool:
        """Remove an IP from the allowlist. Returns True if it was on it."""
        if ip in self.allowlist:
            self.allowlist.discard(ip)
            return True
        return False

    def evaluate(self, src_ip: str) -> tuple[bool, str]:
        if src_ip in self.allowlist:
            with self._lock:
                self.stats["allowed"] += 1
            return True, "allowlisted"
        if src_ip in self.manual_blocks:
            self._record(src_ip, "manual_block")
            return False, "manual_block"
        if src_ip in self.bloom:
            self._record(src_ip, "bloom_hit")
            return False, "bloom_hit"
        if not self.bucket.add(src_ip):
            self.bloom.add(src_ip)
            with self._lock:
                self._blocks[src_ip] = time.time() + self.block_ttl
            self._record(src_ip, "bucket_overflow")
            return False, "bucket_overflow"
        with self._lock:
            self.stats["allowed"] += 1
        return True, "ok"

    def expire_due(self) -> list[str]:
        """Remove blocks whose individual TTL has elapsed. Each expired IP is
        decremented out of the Bloom filter and dropped from the leaky bucket,
        giving it a clean slate. Returns the IPs that were expired."""
        now = time.time()
        with self._lock:
            due = [ip for ip, expiry in self._blocks.items() if expiry <= now]
            for ip in due:
                del self._blocks[ip]
        for ip in due:
            self.bloom.remove(ip)
            self.bucket.remove(ip)
        return due

    def active_blocks(self) -> list[tuple[str, float]]:
        """(ip, seconds_until_expiry) for every IP with a live block,
        soonest-to-expire first."""
        now = time.time()
        with self._lock:
            items = sorted(self._blocks.items(), key=lambda kv: kv[1])
        return [(ip, max(0.0, expiry - now)) for ip, expiry in items]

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
