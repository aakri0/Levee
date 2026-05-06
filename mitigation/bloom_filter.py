import hashlib


class BloomFilter:
    def __init__(self, num_bits: int = 100_000, num_hashes: int = 4):
        self.num_bits = num_bits
        self.num_hashes = num_hashes
        self.bits = bytearray((num_bits + 7) // 8)
        self.added = 0

    def _indices(self, item: str):
        data = item.encode()
        h1 = int.from_bytes(hashlib.md5(data).digest()[:8], "big")
        h2 = int.from_bytes(hashlib.sha1(data).digest()[:8], "big")
        for i in range(self.num_hashes):
            yield (h1 + i * h2) % self.num_bits

    def add(self, item: str) -> None:
        for idx in self._indices(item):
            self.bits[idx >> 3] |= 1 << (idx & 7)
        self.added += 1

    def __contains__(self, item: str) -> bool:
        for idx in self._indices(item):
            if not (self.bits[idx >> 3] & (1 << (idx & 7))):
                return False
        return True

    def estimated_fp_rate(self) -> float:
        import math
        if self.added == 0:
            return 0.0
        return (1 - math.exp(-self.num_hashes * self.added / self.num_bits)) ** self.num_hashes
