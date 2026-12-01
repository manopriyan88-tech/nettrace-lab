"""Hop-by-hop routing: tracert/traceroute parsing, jitter & loss metrics, and approximate geolocation."""

from __future__ import annotations

import platform
import re
import statistics
import subprocess
from dataclasses import dataclass, asdict
from typing import Any

import requests

from nettrace.utils import is_private_ip, mask_ip


@dataclass
class HopRecord:
    hop: int
    ip: str
    rtts_ms: list[float]
    avg_rtt_ms: float | None
    min_rtt_ms: float | None
    max_rtt_ms: float | None
    jitter_ms: float | None
    loss_pct: float
    country: str = "Unknown"
    city: str = "Unknown"
    asn: str = "Unknown"
    org: str = "Unknown"
    lat: float | None = None
    lon: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def compute_hop_metrics(rtts: list[float], total_probes: int = 3) -> dict[str, float | None]:
    """Compute average/min/max RTT, mean consecutive jitter, and packet loss percentage."""
    received = len(rtts)
    probes = max(total_probes, received, 1)
    loss_pct = round(((probes - received) / probes) * 100.0, 1)
    if not rtts:
        return {
            "avg_rtt_ms": None,
            "min_rtt_ms": None,
            "max_rtt_ms": None,
            "jitter_ms": None,
            "loss_pct": 100.0,
        }
    diffs = [abs(rtts[i] - rtts[i - 1]) for i in range(1, len(rtts))]
    jitter = round(sum(diffs) / len(diffs), 2) if diffs else 0.0
    return {
        "avg_rtt_ms": round(statistics.mean(rtts), 2),
        "min_rtt_ms": round(min(rtts), 2),
        "max_rtt_ms": round(max(rtts), 2),
        "jitter_ms": jitter,
        "loss_pct": loss_pct,
    }


def parse_traceroute_output(output: str) -> list[HopRecord]:
    """Parse Windows `tracert -d` or Linux/macOS `traceroute -n` text output into HopRecords."""
    hops: list[HopRecord] = []
    # Match lines beginning with hop number: e.g. "  1     2 ms     1 ms     2 ms  192.168.1.1"
    # or "  4     *        *        *     Request timed out."
    line_re = re.compile(r"^\s*(\d{1,2})\s+(.*)$")
    ip_re = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
    rtt_re = re.compile(r"(?:<\s*1|\d+(?:\.\d+)?)\s*ms", re.IGNORECASE)

    for line in output.splitlines():
        m = line_re.match(line)
        if not m:
            continue
        hop_num = int(m.group(1))
        rest = m.group(2)

        rtts: list[float] = []
        for token in rtt_re.findall(rest):
            cleaned = token.lower().replace("ms", "").strip()
            if cleaned.startswith("<"):
                rtts.append(0.5)
            else:
                try:
                    rtts.append(float(cleaned))
                except ValueError:
                    pass

        stars = len(re.findall(r"(?:^|\s)\*(?:\s|$)", rest))
        total_probes = max(len(rtts) + stars, 3)
        ip_match = ip_re.search(rest)
        ip_str = ip_match.group(1) if ip_match else "*"

        metrics = compute_hop_metrics(rtts, total_probes=total_probes)
        hops.append(
            HopRecord(
                hop=hop_num,
                ip=ip_str,
                rtts_ms=rtts,
                avg_rtt_ms=metrics["avg_rtt_ms"],
                min_rtt_ms=metrics["min_rtt_ms"],
                max_rtt_ms=metrics["max_rtt_ms"],
                jitter_ms=metrics["jitter_ms"],
                loss_pct=float(metrics["loss_pct"] or 0.0),
            )
        )
    return hops


def geolocate_ip(ip_str: str, timeout: float = 2.5) -> dict[str, Any]:
    """Lookup approximate city/country/ASN via ip-api.com (skipped for private/star IPs)."""
    if not ip_str or ip_str == "*":
        return {"country": "Timeout", "city": "-", "asn": "-", "org": "-", "lat": None, "lon": None}
    if is_private_ip(ip_str):
        return {"country": "Local LAN", "city": "Private Network", "asn": "RFC1918", "org": "Local Router", "lat": None, "lon": None}
    try:
        url = f"http://ip-api.com/json/{ip_str}?fields=status,country,city,lat,lon,as,isp"
        resp = requests.get(url, timeout=timeout)
        data = resp.json()
        if data.get("status") == "success":
            return {
                "country": data.get("country", "Unknown"),
                "city": data.get("city", "Unknown"),
                "asn": data.get("as", "Unknown"),
                "org": data.get("isp", "Unknown"),
                "lat": data.get("lat"),
                "lon": data.get("lon"),
            }
    except Exception:
        pass
    return {"country": "Unknown", "city": "Unknown", "asn": "Unknown", "org": "Unknown", "lat": None, "lon": None}


def run_traceroute(
    target: str,
    max_hops: int = 15,
    timeout_sec: int = 35,
    enrich_geo: bool = True,
    mask_privacy: bool = True,
) -> list[dict[str, Any]]:
    """Run system tracert (Windows) or traceroute (Unix) and return structured hop records."""
    system = platform.system()
    if system == "Windows":
        cmd = ["tracert", "-d", "-h", str(max_hops), "-w", "1500", target]
    else:
        cmd = ["traceroute", "-n", "-m", str(max_hops), "-w", "2", target]

    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_sec)
    hops = parse_traceroute_output(proc.stdout)

    results: list[dict[str, Any]] = []
    for h in hops:
        if enrich_geo:
            geo = geolocate_ip(h.ip)
            h.country = geo["country"]
            h.city = geo["city"]
            h.asn = geo["asn"]
            h.org = geo["org"]
            h.lat = geo["lat"]
            h.lon = geo["lon"]
        d = h.to_dict()
        d["ip"] = mask_ip(d["ip"], enabled=mask_privacy)
        results.append(d)
    return results


def generate_sample_trace(mask_privacy: bool = True) -> list[dict[str, Any]]:
    """Generate a realistic offline sample traceroute (including 1 latency-spike anomaly hop)."""
    sample = [
        (1, "192.168.1.1", [1.4, 1.8, 1.5], "Local LAN", "Home Router", "RFC1918", None, None),
        (2, "10.24.0.1", [6.2, 6.8, 6.5], "Local LAN", "ISP Access", "RFC1918", None, None),
        (3, "203.0.113.10", [11.4, 12.1, 11.8], "India", "Chennai", "AS55836 ISP Edge", 13.08, 80.27),
        (4, "203.0.113.45", [18.2, 19.0, 18.5], "India", "Bengaluru", "AS55836 Core", 12.97, 77.59),
        (5, "198.51.100.12", [31.0, 32.4, 31.8], "India", "Mumbai", "AS6453 Transit", 19.07, 72.87),
        (6, "198.51.100.88", [145.0, 210.5, 168.2], "Singapore", "Singapore (Congested)", "AS6453 Transit", 1.35, 103.82),
        (7, "192.0.2.21", [58.4, 59.1, 58.8], "Singapore", "Singapore IX", "AS15169 Edge", 1.35, 103.82),
        (8, "8.8.8.8", [60.1, 60.5, 60.2], "United States", "Anycast Edge", "AS15169 Google", 37.38, -122.08),
    ]
    rows: list[dict[str, Any]] = []
    for hop, ip, rtts, country, city, asn, lat, lon in sample:
        m = compute_hop_metrics(rtts, total_probes=3)
        rec = HopRecord(
            hop=hop,
            ip=mask_ip(ip, enabled=mask_privacy),
            rtts_ms=rtts,
            avg_rtt_ms=m["avg_rtt_ms"],
            min_rtt_ms=m["min_rtt_ms"],
            max_rtt_ms=m["max_rtt_ms"],
            jitter_ms=m["jitter_ms"],
            loss_pct=float(m["loss_pct"] or 0.0),
            country=country,
            city=city,
            asn=asn,
            org=asn,
            lat=lat,
            lon=lon,
        )
        rows.append(rec.to_dict())
    return rows
