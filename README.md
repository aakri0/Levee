# Levee

A small, demonstrable DDoS mitigation engine. Sits in front of a backend as a
TCP proxy and decides per-connection whether to drop or forward, using a
Bloom filter for known bad sources and a leaky bucket for per-IP rate
limiting. A scapy sniffer thread reports live traffic stats to a web
dashboard.

```
client ──► [ Levee :8080 ] ──► [ backend :8080 ]
              │
              ├── Bloom filter   (known bad IPs → drop)
              ├── Leaky bucket   (per-IP rate → drop on overflow, add to bloom)
              ├── Scapy sniffer  (observability: pps, proto mix)
              └── Flask dashboard (:5001)
```

## Quick start

Requires Docker.

```sh
./start.sh up
open http://localhost:5001

./start.sh legit                       # send 5 legitimate requests
RATE=300 DURATION=10 ./start.sh attack # run the flooder
./start.sh logs                        # tail mitigation logs
./start.sh down                        # tear everything down
```

## How it works

The mitigation container is the public face of the system. Every accepted
TCP connection is evaluated:

1. **Bloom filter check.** If the source IP is in the filter, drop.
2. **Leaky bucket.** Add one token. If the bucket overflows, add the IP to
   the bloom filter and drop.
3. Otherwise, splice the connection to the backend.

The Bloom filter is a **counting** Bloom filter: each slot is a small counter,
and a background thread decays (decrements) every counter on an interval. A
blocked IP therefore ages out on its own — blocks are *temporary*, not
permanent-until-restart. Tune the interval with `BLOCK_DECAY_SEC`; the
dashboard shows a live countdown to the next decay pass.

A scapy thread sniffs the mitigation interface for observability only —
packets/sec, protocol mix. Enforcement happens at the proxy layer, where
dropping a SYN means closing the socket without ever opening one upstream.

## Configuration

Set on the `mitigation` service in `docker-compose.yml`:

| Variable | Default | Meaning |
|---|---|---|
| `BUCKET_CAPACITY` | 20 | Max tokens per IP before overflow |
| `BUCKET_LEAK_RATE` | 10 | Tokens drained per second |
| `BLOOM_BITS` | 100000 | Number of counter slots (m) |
| `BLOOM_HASHES` | 4 | Number of hash functions (k) |
| `BLOCK_DECAY_SEC` | 60 | Interval at which Bloom counters decay (block TTL) |
| `TARGET_HOST` | 172.30.0.10 | Backend host the proxy forwards to |
| `TARGET_PORT` | 8080 | Backend port |
| `ALLOWLIST` | (empty) | Comma-separated IPs that always bypass blocking |
| `ALERT_BPS` | 20 | Blocks/sec that trips the dashboard "under attack" status |

At m=100,000 / k=4, the estimated false-positive rate stays under 0.001%
for up to ~1,000 blocked IPs. The dashboard shows the live estimate.

## Layout

```
mitigation/
  main.py          wiring + thread orchestration
  bloom_filter.py  counting Bloom filter + double-hashing + decay
  leaky_bucket.py  per-IP buckets, LRU bounded
  blocker.py       evaluate(ip) → (allowed, reason)
  proxy.py         TCP listener, splices to backend on accept
  sniffer.py       scapy thread, stats only
  geoip.py         best-effort country/ASN lookup, cached
  dashboard.py     Flask /api/stats + index.html
target/server.py   trivial echo backend
attacker/flood.py  multi-threaded TCP connect flood
```

## Allowlist

IPs listed in `ALLOWLIST` skip the Bloom filter and leaky bucket entirely —
they are always forwarded and counted as `allowed`. Useful for trusted
monitoring or health-check sources that should never be throttled. The
dashboard shows the active allowlist.

## API

`GET /api/stats` returns a JSON snapshot:

```json
{
  "uptime_sec": 60,
  "packets_total": 5200,
  "packets_per_sec": 5,
  "proto_counts": {"TCP": 5200},
  "allowed": 25,
  "blocked": 1305,
  "block_reasons": {"bucket_overflow": 1, "bloom_hit": 1304},
  "bloom": {"added": 1, "bits": 100000, "hashes": 4, "decays": 0,
            "decay_interval": 60, "seconds_to_decay": 42,
            "fill_ratio": 0.00004, "estimated_fp_rate": 0.0},
  "top_buckets": [{"ip": "172.30.0.30", "level": 0.0}],
  "recent_blocks": [{"ts": 1778..., "ip": "172.30.0.30", "reason": "bloom_hit",
                     "geo": {"country": "Private network", "asn": "-"}}],
  "allowlist": ["172.30.0.50"],
  "manual_blocks": ["203.0.113.7"],
  "history": [{"ts": 1778..., "pps": 5, "bps": 0}]
}
```

`GET /metrics` exposes the same counters in Prometheus text format, ready to
scrape (`levee_connections_blocked_total`, `levee_packets_per_second`, etc.).

Other endpoints:

- `GET /healthz` — liveness probe, returns `{"status": "ok", "uptime_sec": N}`.
- `GET /api/blocks.csv` — recent blocks as a downloadable CSV (timestamp, IP,
  reason, country, ASN), handy as grading evidence.

The dashboard shows a live "system protected / under attack" status panel
that flips when blocks/sec crosses `ALERT_BPS`.

### Manual block / unblock

Block or unblock an IP by hand:

```sh
curl -X POST localhost:5001/api/block   -H 'Content-Type: application/json' -d '{"ip":"203.0.113.7"}'
curl -X POST localhost:5001/api/unblock -H 'Content-Type: application/json' -d '{"ip":"203.0.113.7"}'
```

Manual blocks are kept in a separate set (not the Bloom filter), so they can
be removed again. `unblock` only clears manual blocks; a Bloom-filter block
instead expires on its own once the counters decay. Each blocked IP in
`recent_blocks` is enriched with a best-effort Geo-IP lookup (country + ASN);
private/reserved addresses are labelled locally without a network call.

## Limitations

This is a teaching-grade demo, not a production WAF. See [SECURITY.md](SECURITY.md)
for the security model, and the limitations specifically:

- The counting Bloom filter decays globally — every counter drops together,
  so block TTL is approximate, not a precise per-IP timer.
- Per-IP bucket dict is LRU-bounded at 10k entries.
- Enforcement is at L4 (TCP `accept`), so a pure SYN flood that never
  completes handshake is observed by the sniffer but not throttled.

## License

[MIT](LICENSE).
