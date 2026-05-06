import threading
import time

from flask import Flask, jsonify, render_template


def run_dashboard(stats: dict, stats_lock: threading.Lock, blocker, bucket, bloom,
                  host: str = "0.0.0.0", port: int = 5000):
    app = Flask(__name__)

    @app.route("/")
    def index():
        return render_template("index.html")

    @app.route("/api/stats")
    def api_stats():
        with stats_lock:
            snap = {
                "uptime_sec": int(time.time() - stats["started_at"]),
                "packets_total": stats["packets_total"],
                "packets_per_sec": stats["packets_per_sec"],
                "proto_counts": dict(stats["proto_counts"]),
                "allowed": stats["allowed"],
                "blocked": stats["blocked"],
                "block_reasons": dict(stats["block_reasons"]),
            }
        snap["bloom"] = {
            "added": bloom.added,
            "bits": bloom.num_bits,
            "hashes": bloom.num_hashes,
            "estimated_fp_rate": round(bloom.estimated_fp_rate(), 6),
        }
        snap["top_buckets"] = [
            {"ip": ip, "level": round(lvl, 2)} for ip, lvl in bucket.snapshot(top_n=10)
        ]
        snap["recent_blocks"] = [
            {"ts": ts, "ip": ip, "reason": reason}
            for ts, ip, reason in blocker.recent_blocks(20)
        ]
        return jsonify(snap)

    app.run(host=host, port=port, threaded=True, use_reloader=False)
