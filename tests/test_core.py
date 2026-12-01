"""22+ offline unit tests for NetTrace Lab core modules (no internet or admin required)."""

from __future__ import annotations

import socket
import struct
import sys
import unittest
from pathlib import Path

# Allow running `python tests\test_core.py` directly from project root
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from nettrace.anomaly import compute_robust_zscore, detect_anomalies, generate_synthetic_telemetry
from nettrace.network_inspector import (
    STUN_MAGIC_COOKIE,
    build_dns_query,
    build_stun_binding_request,
    parse_arp_table,
    parse_dns_response,
    parse_stun_binding_response,
    parse_windows_ipconfig,
)
from nettrace.packet_analyzer import (
    build_encapsulation_layers,
    parse_ipv4_header,
    parse_tcp_header,
    parse_udp_header,
)
from nettrace.route_tracer import (
    compute_hop_metrics,
    generate_sample_trace,
    parse_traceroute_output,
)
from nettrace.utils import is_private_ip, is_valid_ip, mask_ip, mask_mac, sanitize_text


class TestUtils(unittest.TestCase):
    def test_01_is_private_ip(self):
        self.assertTrue(is_private_ip("192.168.1.10"))
        self.assertTrue(is_private_ip("10.0.0.1"))
        self.assertFalse(is_private_ip("8.8.8.8"))

    def test_02_is_valid_ip(self):
        self.assertTrue(is_valid_ip("127.0.0.1"))
        self.assertTrue(is_valid_ip("2001:4860:4860::8888"))
        self.assertFalse(is_valid_ip("999.999.1.1"))

    def test_03_mask_ip_private_and_public(self):
        self.assertEqual(mask_ip("192.168.1.42", enabled=True), "192.168.x.x")
        self.assertEqual(mask_ip("8.8.8.8", enabled=True), "<PUBLIC_IP>")
        self.assertEqual(mask_ip("8.8.8.8", enabled=False), "8.8.8.8")

    def test_04_mask_mac(self):
        self.assertEqual(mask_mac("00-11-22-33-44-55", enabled=True), "aa:bb:cc:dd:ee:ff")
        self.assertEqual(mask_mac("00:11:22:33:44:55", enabled=False), "00:11:22:33:44:55")

    def test_05_sanitize_text(self):
        out = sanitize_text("Host 192.168.1.5 MAC 01:23:45:67:89:ab Pub 8.8.4.4", enabled=True)
        self.assertIn("192.168.x.x", out)
        self.assertIn("aa:bb:cc:dd:ee:ff", out)
        self.assertIn("<PUBLIC_IP>", out)


class TestDNSAndLocalNet(unittest.TestCase):
    def test_06_build_dns_query_A(self):
        tid, pkt = build_dns_query("example.com", qtype="A", tx_id=0x1234)
        self.assertEqual(tid, 0x1234)
        self.assertEqual(pkt[:2], b"\x12\x34")
        self.assertIn(b"\x07example\x03com\x00", pkt)

    def test_07_build_dns_query_AAAA(self):
        _, pkt = build_dns_query("example.com", qtype="AAAA", tx_id=0xABCD)
        self.assertEqual(pkt[-4:], struct.pack("!HH", 28, 1))

    def test_08_parse_dns_response_A(self):
        _, query = build_dns_query("example.com", qtype="A", tx_id=0x1111)
        # Convert query header to response with ANCOUNT=1
        header = struct.pack("!HHHHHH", 0x1111, 0x8180, 1, 1, 0, 0)
        question = query[12:]
        # Answer: pointer to offset 12 (0xC00C), TYPE=A(1), CLASS=IN(1), TTL=60, RDLEN=4, IP=93.184.216.34
        answer = struct.pack("!HHHIH", 0xC00C, 1, 1, 60, 4) + socket.inet_aton("93.184.216.34")
        parsed = parse_dns_response(header + question + answer)
        self.assertEqual(parsed["tx_id"], 0x1111)
        self.assertEqual(parsed["answers"][0]["value"], "93.184.216.34")
        self.assertEqual(parsed["answers"][0]["type"], "A")

    def test_09_parse_dns_response_short_raises(self):
        with self.assertRaises(ValueError):
            parse_dns_response(b"\x00\x01")

    def test_10_parse_windows_ipconfig(self):
        sample = """
        Wireless LAN adapter Wi-Fi:
           IPv4 Address. . . . . . . . . . . : 192.168.1.25
           Subnet Mask . . . . . . . . . . . : 255.255.255.0
           Default Gateway . . . . . . . . . : 192.168.1.1
        """
        res = parse_windows_ipconfig(sample)
        self.assertEqual(res["private_ip"], "192.168.1.25")
        self.assertEqual(res["subnet_mask"], "255.255.255.0")
        self.assertEqual(res["default_gateway"], "192.168.1.1")

    def test_11_parse_arp_table_windows(self):
        sample = """
        Interface: 192.168.1.25 --- 0x4
          Internet Address      Physical Address      Type
          192.168.1.1           aa-bb-cc-dd-ee-01     dynamic
          192.168.1.255         ff-ff-ff-ff-ff-ff     static
        """
        entries = parse_arp_table(sample)
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[0]["ip"], "192.168.1.1")
        self.assertEqual(entries[0]["mac"], "aa:bb:cc:dd:ee:01")

    def test_12_build_and_parse_stun(self):
        tid, req = build_stun_binding_request(b"\x01" * 12)
        self.assertEqual(len(req), 20)
        # Build synthetic STUN Binding Success Response with XOR-MAPPED-ADDRESS for 203.0.113.5:54321
        xport = 54321 ^ (STUN_MAGIC_COOKIE >> 16)
        xip = struct.unpack("!I", socket.inet_aton("203.0.113.5"))[0] ^ STUN_MAGIC_COOKIE
        attr_val = struct.pack("!BBHI", 0, 1, xport, xip)
        attr = struct.pack("!HH", 0x0020, len(attr_val)) + attr_val
        resp = struct.pack("!HHI12s", 0x0101, len(attr), STUN_MAGIC_COOKIE, tid) + attr
        parsed = parse_stun_binding_response(resp)
        self.assertEqual(parsed["public_ip"], "203.0.113.5")
        self.assertEqual(parsed["mapped_port"], 54321)
        self.assertEqual(parsed["attribute"], "XOR-MAPPED-ADDRESS")


class TestRouting(unittest.TestCase):
    def test_13_compute_hop_metrics_normal(self):
        m = compute_hop_metrics([10.0, 14.0, 12.0], total_probes=3)
        self.assertEqual(m["avg_rtt_ms"], 12.0)
        self.assertEqual(m["min_rtt_ms"], 10.0)
        self.assertEqual(m["max_rtt_ms"], 14.0)
        self.assertEqual(m["jitter_ms"], 3.0)
        self.assertEqual(m["loss_pct"], 0.0)

    def test_14_compute_hop_metrics_timeout(self):
        m = compute_hop_metrics([], total_probes=3)
        self.assertIsNone(m["avg_rtt_ms"])
        self.assertEqual(m["loss_pct"], 100.0)

    def test_15_parse_windows_tracert(self):
        sample = """
        Tracing route to 8.8.8.8 over a maximum of 15 hops:
          1    <1 ms     1 ms     1 ms  192.168.1.1
          2     *        *        *     Request timed out.
          3    12 ms    14 ms    13 ms  203.0.113.10
        """
        hops = parse_traceroute_output(sample)
        self.assertEqual(len(hops), 3)
        self.assertEqual(hops[0].ip, "192.168.1.1")
        self.assertEqual(hops[1].loss_pct, 100.0)
        self.assertEqual(hops[2].avg_rtt_ms, 13.0)

    def test_16_generate_sample_trace_masked(self):
        rows = generate_sample_trace(mask_privacy=True)
        self.assertGreaterEqual(len(rows), 8)
        self.assertEqual(rows[0]["ip"], "192.168.x.x")
        self.assertEqual(rows[-1]["ip"], "<PUBLIC_IP>")


class TestPackets(unittest.TestCase):
    def test_17_encapsulation_layers(self):
        layers = build_encapsulation_layers(app_payload="HELLO", protocol="TCP")
        self.assertEqual(len(layers), 4)
        self.assertEqual(layers[0]["total_bytes"], 5)
        self.assertEqual(layers[1]["header_bytes"], 20)
        self.assertEqual(layers[3]["total_bytes"], 5 + 20 + 20 + 18)

    def test_18_parse_ipv4_header(self):
        raw = bytes.fromhex("4500003c1c4640004006b1e6c0a8010a08080808")
        hdr = parse_ipv4_header(raw, mask_privacy=False)
        self.assertEqual(hdr["version"], 4)
        self.assertEqual(hdr["ttl"], 64)
        self.assertEqual(hdr["protocol"], "TCP")
        self.assertEqual(hdr["src_ip"], "192.168.1.10")
        self.assertEqual(hdr["dst_ip"], "8.8.8.8")

    def test_19_parse_tcp_header(self):
        raw = bytes.fromhex("d43101bb00000001000000005002ffff00000000")
        hdr = parse_tcp_header(raw)
        self.assertEqual(hdr["src_port"], 54321)
        self.assertEqual(hdr["dst_port"], 443)
        self.assertIn("SYN", hdr["flags"])

    def test_20_parse_udp_header(self):
        raw = bytes.fromhex("d431003500280000")
        hdr = parse_udp_header(raw)
        self.assertEqual(hdr["src_port"], 54321)
        self.assertEqual(hdr["dst_port"], 53)
        self.assertEqual(hdr["length"], 40)


class TestAnomalyDetection(unittest.TestCase):
    def test_21_robust_zscore_flags_spike(self):
        scores = compute_robust_zscore([10, 11, 10, 12, 11, 10, 150])
        self.assertGreater(abs(scores[-1]), 3.5)

    def test_22_detect_anomalies_both_methods(self):
        df = generate_synthetic_telemetry(n_points=40, seed=42)
        out = detect_anomalies(df, contamination=0.1, z_threshold=3.5)
        self.assertIn("iforest_anomaly", out.columns)
        self.assertIn("zscore_anomaly", out.columns)
        self.assertGreaterEqual(int(out["iforest_anomaly"].sum()), 1)
        self.assertGreaterEqual(int(out["zscore_anomaly"].sum()), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
