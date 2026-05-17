"""Best-effort Geo-IP enrichment for blocked IPs.

Private/reserved addresses are classified locally without a network call.
Public addresses are resolved via the free ip-api.com endpoint and cached,
so each IP is looked up at most once. Lookups never raise — on any failure
the result is simply {"country": "Unknown", "asn": "-"}.
"""

import ipaddress
import json
import threading
import urllib.request

_cache: dict[str, dict] = {}
_lock = threading.Lock()

_UNKNOWN = {"country": "Unknown", "asn": "-"}


def _classify_local(ip_obj) -> str | None:
    if ip_obj.is_loopback:
        return "Loopback"
    if ip_obj.is_private:
        return "Private network"
    if ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_reserved:
        return "Reserved"
    return None


def _query_remote(ip: str) -> dict:
    url = f"http://ip-api.com/json/{ip}?fields=country,as"
    try:
        with urllib.request.urlopen(url, timeout=2) as resp:
            data = json.loads(resp.read().decode())
        return {
            "country": data.get("country") or "Unknown",
            "asn": data.get("as") or "-",
        }
    except Exception:
        return dict(_UNKNOWN)


def lookup(ip: str) -> dict:
    with _lock:
        cached = _cache.get(ip)
    if cached is not None:
        return cached

    try:
        ip_obj = ipaddress.ip_address(ip)
    except ValueError:
        return dict(_UNKNOWN)

    label = _classify_local(ip_obj)
    if label is not None:
        result = {"country": label, "asn": "-"}
    else:
        result = _query_remote(ip)

    # Cache everything except transient failures, so a later retry can succeed.
    if result["country"] != "Unknown":
        with _lock:
            _cache[ip] = result
    return result
