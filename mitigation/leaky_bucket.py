import threading
import time
from collections import OrderedDict


class LeakyBucketRegistry:
    """Per-IP leaky buckets. Each bucket leaks at `leak_rate` tokens/sec.
    add(ip) returns True if the packet fits, False if the bucket overflows."""

    def __init__(self, capacity: float = 20.0, leak_rate: float = 10.0,
                 max_tracked: int = 10_000):
        self.capacity = capacity
        self.leak_rate = leak_rate
        self.max_tracked = max_tracked
        self._buckets: "OrderedDict[str, tuple[float, float]]" = OrderedDict()
        self._lock = threading.Lock()

    def add(self, ip: str, amount: float = 1.0) -> bool:
        now = time.monotonic()
        with self._lock:
            level, last = self._buckets.get(ip, (0.0, now))
            level = max(0.0, level - (now - last) * self.leak_rate)
            if level + amount > self.capacity:
                self._buckets[ip] = (level, now)
                self._buckets.move_to_end(ip)
                return False
            level += amount
            self._buckets[ip] = (level, now)
            self._buckets.move_to_end(ip)
            if len(self._buckets) > self.max_tracked:
                self._buckets.popitem(last=False)
            return True

    def remove(self, ip: str) -> bool:
        """Drop an IP's bucket entirely. Returns True if it was being tracked."""
        with self._lock:
            return self._buckets.pop(ip, None) is not None

    def count(self) -> int:
        with self._lock:
            return len(self._buckets)

    def totals(self) -> "tuple[float, int]":
        """(packets_remaining, ips_tracked): tokens still sitting in all
        buckets (after applying leak) and how many IPs are tracked."""
        now = time.monotonic()
        with self._lock:
            remaining = 0.0
            for level, last in self._buckets.values():
                remaining += max(0.0, level - (now - last) * self.leak_rate)
            return remaining, len(self._buckets)

    def snapshot(self, top_n: int = 10):
        now = time.monotonic()
        with self._lock:
            items = []
            for ip, (level, last) in self._buckets.items():
                cur = max(0.0, level - (now - last) * self.leak_rate)
                items.append((ip, cur))
        items.sort(key=lambda x: x[1], reverse=True)
        return items[:top_n]
