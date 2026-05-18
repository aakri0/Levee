import csv
import io
import os
import threading
import time

from flask import Flask, Response, jsonify, render_template, request

import geoip


def run_dashboard(stats: dict, stats_lock: threading.Lock, blocker, bucket, bloom,
                  host: str = "0.0.0.0", port: int = 5000):
    app = Flask(__name__)
    alert_threshold_bps = int(os.environ.get("ALERT_BPS", 20))

    @app.route("/")
    def index():
        return render_template("index.html")

    def _snapshot():
        with stats_lock:
            snap = {
                "uptime_sec": int(time.time() - stats["started_at"]),
                "packets_total": stats["packets_total"],
                "packets_per_sec": stats["packets_per_sec"],
                "proto_counts": dict(stats["proto_counts"]),
                "allowed": stats["allowed"],
                "blocked": stats["blocked"],
                "block_reasons": dict(stats["block_reasons"]),
                "history": list(stats["history"]),
            }
        snap["bloom"] = {
            "added": bloom.added,
            "bits": bloom.num_bits,
            "hashes": bloom.num_hashes,
            "removed": bloom.removed,
            "fill_ratio": round(bloom.fill_ratio(), 6),
            "estimated_fp_rate": round(bloom.estimated_fp_rate(), 6),
        }
        snap["active_blocks"] = [
            {"ip": ip, "expires_in": round(secs, 1)}
            for ip, secs in blocker.active_blocks()
        ]
        remaining, tracked = bucket.totals()
        snap["bucket"] = {
            "leak_rate": bucket.leak_rate,
            "capacity": bucket.capacity,
            "packets_remaining": round(remaining, 1),
            "tracked_ips": tracked,
        }
        snap["allowlist"] = sorted(blocker.allowlist)
        snap["manual_blocks"] = sorted(blocker.manual_blocks)
        snap["top_buckets"] = [
            {"ip": ip, "level": round(lvl, 2)} for ip, lvl in bucket.snapshot(top_n=10)
        ]
        snap["recent_blocks"] = [
            {"ts": ts, "ip": ip, "reason": reason, "geo": geoip.lookup(ip)}
            for ts, ip, reason in blocker.recent_blocks(20)
        ]
        snap["alert_threshold_bps"] = alert_threshold_bps
        return snap

    @app.route("/api/stats")
    def api_stats():
        return jsonify(_snapshot())

    @app.route("/healthz")
    def healthz():
        with stats_lock:
            uptime = int(time.time() - stats["started_at"])
        return jsonify({"status": "ok", "uptime_sec": uptime})

    @app.route("/api/blocks.csv")
    def blocks_csv():
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["timestamp", "ip", "reason", "country", "asn"])
        for ts, ip, reason in blocker.recent_blocks(200):
            geo = geoip.lookup(ip)
            writer.writerow([ts, ip, reason, geo["country"], geo["asn"]])
        return Response(
            buf.getvalue(),
            mimetype="text/csv",
            headers={"Content-Disposition": "attachment; filename=levee_blocks.csv"},
        )

    def _request_ip():
        data = request.get_json(silent=True) or {}
        return (data.get("ip") or "").strip()

    @app.route("/api/block", methods=["POST"])
    def api_block():
        ip = _request_ip()
        if not ip:
            return jsonify({"error": "missing 'ip' in JSON body"}), 400
        blocker.block(ip)
        return jsonify({"blocked": ip, "manual_blocks": sorted(blocker.manual_blocks)})

    @app.route("/api/unblock", methods=["POST"])
    def api_unblock():
        ip = _request_ip()
        if not ip:
            return jsonify({"error": "missing 'ip' in JSON body"}), 400
        was_manual = blocker.unblock(ip)
        note = "ok"
        if not was_manual:
            note = "IP was not manually blocked"
        elif ip in blocker.bloom:
            note = "manual block removed, but IP is still in the Bloom filter (no eviction)"
        return jsonify({
            "unblocked": ip,
            "was_manually_blocked": was_manual,
            "note": note,
            "manual_blocks": sorted(blocker.manual_blocks),
        })

    @app.route("/api/allow", methods=["POST"])
    def api_allow():
        ip = _request_ip()
        if not ip:
            return jsonify({"error": "missing 'ip' in JSON body"}), 400
        blocker.allow(ip)
        return jsonify({"allowed": ip, "allowlist": sorted(blocker.allowlist)})

    @app.route("/api/unallow", methods=["POST"])
    def api_unallow():
        ip = _request_ip()
        if not ip:
            return jsonify({"error": "missing 'ip' in JSON body"}), 400
        was_allowed = blocker.unallow(ip)
        return jsonify({
            "removed": ip,
            "was_allowlisted": was_allowed,
            "allowlist": sorted(blocker.allowlist),
        })

    @app.route("/metrics")
    def metrics():
        s = _snapshot()
        lines = [
            "# HELP levee_uptime_seconds Time since the mitigation engine started.",
            "# TYPE levee_uptime_seconds gauge",
            f"levee_uptime_seconds {s['uptime_sec']}",
            "# HELP levee_packets_total Packets observed by the sniffer.",
            "# TYPE levee_packets_total counter",
            f"levee_packets_total {s['packets_total']}",
            "# HELP levee_packets_per_second Packets observed in the last second.",
            "# TYPE levee_packets_per_second gauge",
            f"levee_packets_per_second {s['packets_per_sec']}",
            "# HELP levee_connections_allowed_total Connections forwarded to the backend.",
            "# TYPE levee_connections_allowed_total counter",
            f"levee_connections_allowed_total {s['allowed']}",
            "# HELP levee_connections_blocked_total Connections dropped at the proxy.",
            "# TYPE levee_connections_blocked_total counter",
            f"levee_connections_blocked_total {s['blocked']}",
            "# HELP levee_blocks_by_reason_total Blocked connections grouped by reason.",
            "# TYPE levee_blocks_by_reason_total counter",
        ]
        for reason, count in s["block_reasons"].items():
            lines.append(f'levee_blocks_by_reason_total{{reason="{reason}"}} {count}')
        lines += [
            "# HELP levee_bloom_added Total IPs inserted into the Bloom filter.",
            "# TYPE levee_bloom_added gauge",
            f"levee_bloom_added {s['bloom']['added']}",
            "# HELP levee_bloom_estimated_fp_rate Estimated Bloom false-positive rate.",
            "# TYPE levee_bloom_estimated_fp_rate gauge",
            f"levee_bloom_estimated_fp_rate {s['bloom']['estimated_fp_rate']}",
        ]
        return "\n".join(lines) + "\n", 200, {"Content-Type": "text/plain; version=0.0.4"}

    app.run(host=host, port=port, threaded=True, use_reloader=False)
