import os
import threading
import time
from collections import deque

from bloom_filter import BloomFilter
from leaky_bucket import LeakyBucketRegistry
from blocker import Blocker
from sniffer import PacketSniffer
from proxy import TCPProxy
from dashboard import run_dashboard


def env_int(name: str, default: int) -> int:
    return int(os.environ.get(name, default))


def env_float(name: str, default: float) -> float:
    return float(os.environ.get(name, default))


def start_sampler(stats: dict, stats_lock: threading.Lock):
    """Append a (pps, blocks/sec) sample every second for the live chart."""
    def run():
        last_blocked = 0
        while True:
            time.sleep(1)
            with stats_lock:
                blocked = stats["blocked"]
                stats["history"].append({
                    "ts": time.time(),
                    "pps": stats["packets_per_sec"],
                    "bps": max(0, blocked - last_blocked),
                })
                last_blocked = blocked
    threading.Thread(target=run, daemon=True).start()


def start_reaper(blocker, bucket, interval_sec: float = 1.0):
    """Expire per-IP blocks whose TTL has elapsed. Idles while the leaky
    bucket tracks no IPs — nothing can be blocked, so there is nothing to do."""
    def run():
        while True:
            time.sleep(interval_sec)
            if bucket.count() == 0:
                continue
            blocker.expire_due()
    threading.Thread(target=run, daemon=True).start()


def main():
    target_host = os.environ.get("TARGET_HOST", "172.30.0.10")
    target_port = env_int("TARGET_PORT", 8080)
    iface = os.environ.get("SNIFF_IFACE", "eth0")

    bloom = BloomFilter(
        num_bits=env_int("BLOOM_BITS", 100_000),
        num_hashes=env_int("BLOOM_HASHES", 4),
    )
    bucket = LeakyBucketRegistry(
        capacity=env_float("BUCKET_CAPACITY", 20.0),
        leak_rate=env_float("BUCKET_LEAK_RATE", 10.0),
    )

    stats_lock = threading.Lock()
    stats = {
        "started_at": time.time(),
        "packets_total": 0,
        "packets_per_sec": 0,
        "proto_counts": {},
        "allowed": 0,
        "blocked": 0,
        "block_reasons": {},
        "history": deque(maxlen=60),
    }

    allowlist = {
        ip.strip() for ip in os.environ.get("ALLOWLIST", "").split(",") if ip.strip()
    }
    if allowlist:
        print(f"[levee] allowlist active for {len(allowlist)} IP(s): {sorted(allowlist)}")

    block_ttl = env_int("BLOCK_TTL_SEC", 60)
    blocker = Blocker(bloom, bucket, stats, allowlist=allowlist, block_ttl=block_ttl)

    sniffer = PacketSniffer(iface=iface, stats=stats, stats_lock=stats_lock)
    sniffer.start()

    proxy = TCPProxy(listen_port=8080, target_host=target_host,
                     target_port=target_port, blocker=blocker)
    proxy.start()

    start_sampler(stats, stats_lock)

    start_reaper(blocker, bucket)
    print(f"[levee] temporary blocks: each blocked IP expires {block_ttl}s "
          f"after it is blocked, then leaves the Bloom filter and leaky bucket")

    print(f"[levee] mitigation up. proxying :8080 -> {target_host}:{target_port}, sniffing {iface}")
    run_dashboard(stats, stats_lock, blocker, bucket, bloom, host="0.0.0.0", port=5000)


if __name__ == "__main__":
    main()
