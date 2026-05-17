import hashlib
import threading


class BloomFilter:
    """Counting Bloom filter with decay.

    Each slot is an 8-bit counter rather than a single bit, so membership can
    fade: a periodic decay() decrements every counter, and an IP ages out once
    all of its counters reach zero. This turns blocks into *temporary* blocks
    instead of permanent-until-restart ones.
    """

    def __init__(self, num_bits: int = 100_000, num_hashes: int = 4):
        self.num_bits = num_bits
        self.num_hashes = num_hashes
        self.counters = bytearray(num_bits)
        self.added = 0          # cumulative add() calls
        self.decays = 0         # cumulative decay() passes
        self.decay_interval = 0     # seconds between decay passes (set by decay thread)
        self.next_decay_at = 0.0    # wall-clock time of the next decay pass
        self._lock = threading.Lock()

    def _indices(self, item: str):
        data = item.encode()
        h1 = int.from_bytes(hashlib.md5(data).digest()[:8], "big")
        h2 = int.from_bytes(hashlib.sha1(data).digest()[:8], "big")
        for i in range(self.num_hashes):
            yield (h1 + i * h2) % self.num_bits

    def add(self, item: str) -> None:
        with self._lock:
            for idx in self._indices(item):
                if self.counters[idx] < 255:
                    self.counters[idx] += 1
            self.added += 1

    def __contains__(self, item: str) -> bool:
        with self._lock:
            return all(self.counters[idx] > 0 for idx in self._indices(item))

    def decay(self) -> None:
        """Decrement every non-zero counter by one. Entries added before the
        previous decay pass drop to zero and stop matching."""
        with self._lock:
            c = self.counters
            for i in range(len(c)):
                if c[i]:
                    c[i] -= 1
            self.decays += 1

    def fill_ratio(self) -> float:
        with self._lock:
            nonzero = sum(1 for v in self.counters if v)
        return nonzero / self.num_bits

    def estimated_fp_rate(self) -> float:
        return self.fill_ratio() ** self.num_hashes
