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


def start_decay(bloom, interval_sec: int):
    """Periodically decay the counting Bloom filter so blocks expire."""
    bloom.decay_interval = interval_sec

    def run():
        while True:
            bloom.next_decay_at = time.time() + interval_sec
            time.sleep(interval_sec)
            bloom.decay()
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

    blocker = Blocker(bloom, bucket, stats, allowlist=allowlist)

    sniffer = PacketSniffer(iface=iface, stats=stats, stats_lock=stats_lock)
    sniffer.start()

    proxy = TCPProxy(listen_port=8080, target_host=target_host,
                     target_port=target_port, blocker=blocker)
    proxy.start()

    start_sampler(stats, stats_lock)

    decay_sec = env_int("BLOCK_DECAY_SEC", 60)
    start_decay(bloom, decay_sec)
    print(f"[levee] temporary blocks: Bloom filter decays every {decay_sec}s")

    print(f"[levee] mitigation up. proxying :8080 -> {target_host}:{target_port}, sniffing {iface}")
    run_dashboard(stats, stats_lock, blocker, bucket, bloom, host="0.0.0.0", port=5000)


if __name__ == "__main__":
    main()
