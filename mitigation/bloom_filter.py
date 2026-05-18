import hashlib
import threading


class BloomFilter:
    """Counting Bloom filter.

    Each slot is an 8-bit counter rather than a single bit. Counting is what
    makes per-entry removal possible: when a blocked IP's TTL expires, remove()
    decrements its counters so it stops matching. A plain bit-array Bloom
    filter could never un-set a member.
    """

    def __init__(self, num_bits: int = 100_000, num_hashes: int = 4):
        self.num_bits = num_bits
        self.num_hashes = num_hashes
        self.counters = bytearray(num_bits)
        self.added = 0          # cumulative add() calls
        self.removed = 0        # cumulative remove() calls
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

    def remove(self, item: str) -> None:
        """Decrement the counters for an item, undoing one add(). Once every
        counter reaches zero the item no longer matches."""
        with self._lock:
            for idx in self._indices(item):
                if self.counters[idx] > 0:
                    self.counters[idx] -= 1
            self.removed += 1

    def __contains__(self, item: str) -> bool:
        with self._lock:
            return all(self.counters[idx] > 0 for idx in self._indices(item))

    def fill_ratio(self) -> float:
        with self._lock:
            nonzero = sum(1 for v in self.counters if v)
        return nonzero / self.num_bits

    def estimated_fp_rate(self) -> float:
        return self.fill_ratio() ** self.num_hashes
