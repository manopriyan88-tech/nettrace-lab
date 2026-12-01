"""Packet header parsing (IPv4/TCP/UDP), TCP/IP encapsulation model, and optional Scapy sniffer."""

from __future__ import annotations

import socket
import struct
from typing import Any

from nettrace.utils import mask_ip

PROTOCOL_NAMES = {1: "ICMP", 6: "TCP", 17: "UDP"}


def build_encapsulation_layers(
    app_payload: str = "GET / HTTP/1.1",
    src_port: int = 54321,
    dst_port: int = 443,
    src_ip: str = "192.168.x.x",
    dst_ip: str = "142.250.x.x",
    protocol: str = "TCP",
) -> list[dict[str, Any]]:
    """Build an educational layer-by-layer encapsulation breakdown (L7 -> L2)."""
    payload_bytes = len(app_payload.encode("utf-8"))
    l4_header = 20 if protocol.upper() == "TCP" else 8
    l3_header = 20
    l2_header = 14
    l2_fcs = 4
    total_frame = payload_bytes + l4_header + l3_header + l2_header + l2_fcs
    return [
        {
            "layer": "Layer 7 — Application",
            "pdu": "Data",
            "header_bytes": 0,
            "total_bytes": payload_bytes,
            "summary": f"Payload: '{app_payload[:40]}' ({payload_bytes} B)",
        },
        {
            "layer": "Layer 4 — Transport",
            "pdu": "Segment" if protocol.upper() == "TCP" else "Datagram",
            "header_bytes": l4_header,
            "total_bytes": payload_bytes + l4_header,
            "summary": f"{protocol.upper()} Src Port {src_port} (ephemeral) -> Dst Port {dst_port}",
        },
        {
            "layer": "Layer 3 — Network",
            "pdu": "Packet",
            "header_bytes": l3_header,
            "total_bytes": payload_bytes + l4_header + l3_header,
            "summary": f"IPv4 {src_ip} -> {dst_ip} | TTL=64 | Proto={protocol.upper()}",
        },
        {
            "layer": "Layer 2 — Data Link",
            "pdu": "Frame",
            "header_bytes": l2_header + l2_fcs,
            "total_bytes": total_frame,
            "summary": "Ethernet II | Src MAC aa:bb:cc:dd:ee:ff -> Gateway MAC | EtherType 0x0800",
        },
    ]


def parse_ipv4_header(raw_bytes: bytes, mask_privacy: bool = True) -> dict[str, Any]:
    """Parse the first 20 bytes of a raw IPv4 packet header."""
    if len(raw_bytes) < 20:
        raise ValueError("IPv4 header requires at least 20 bytes.")
    ver_ihl, tos, total_len, ident, flags_frag, ttl, proto, checksum, src, dst = struct.unpack(
        "!BBHHHBBH4s4s", raw_bytes[:20]
    )
    version = ver_ihl >> 4
    ihl_bytes = (ver_ihl & 0x0F) * 4
    src_ip = socket.inet_ntoa(src)
    dst_ip = socket.inet_ntoa(dst)
    return {
        "version": version,
        "header_len_bytes": ihl_bytes,
        "total_length": total_len,
        "identification": ident,
        "ttl": ttl,
        "protocol_num": proto,
        "protocol": PROTOCOL_NAMES.get(proto, str(proto)),
        "src_ip": mask_ip(src_ip, enabled=mask_privacy),
        "dst_ip": mask_ip(dst_ip, enabled=mask_privacy),
    }


def parse_tcp_header(raw_bytes: bytes) -> dict[str, Any]:
    """Parse the first 20 bytes of a raw TCP segment header."""
    if len(raw_bytes) < 20:
        raise ValueError("TCP header requires at least 20 bytes.")
    src_port, dst_port, seq, ack, offset_flags, window, checksum, urgent = struct.unpack(
        "!HHLLHHHH", raw_bytes[:20]
    )
    data_offset = (offset_flags >> 12) * 4
    flags_bits = offset_flags & 0x3F
    flag_names = [
        name
        for bit, name in [(0x01, "FIN"), (0x02, "SYN"), (0x04, "RST"), (0x08, "PSH"), (0x10, "ACK"), (0x20, "URG")]
        if flags_bits & bit
    ]
    return {
        "src_port": src_port,
        "dst_port": dst_port,
        "seq": seq,
        "ack": ack,
        "header_len_bytes": data_offset,
        "flags": ",".join(flag_names) if flag_names else "NONE",
        "window_size": window,
    }


def parse_udp_header(raw_bytes: bytes) -> dict[str, Any]:
    """Parse an 8-byte raw UDP datagram header."""
    if len(raw_bytes) < 8:
        raise ValueError("UDP header requires at least 8 bytes.")
    src_port, dst_port, length, checksum = struct.unpack("!HHHH", raw_bytes[:8])
    return {
        "src_port": src_port,
        "dst_port": dst_port,
        "length": length,
        "checksum": hex(checksum),
    }


def check_scapy_available() -> dict[str, Any]:
    """Check if scapy is importable in the current Python environment."""
    try:
        import scapy.all as scapy  # noqa: F401
        return {"available": True, "message": "Scapy is installed."}
    except Exception as exc:
        return {"available": False, "message": f"Scapy not available: {exc}"}


def capture_packets_scapy(
    count: int = 10,
    timeout: int = 8,
    bpf_filter: str = "ip",
    mask_privacy: bool = True,
) -> dict[str, Any]:
    """Capture live packets on the user's own interface using Scapy (requires Npcap + Admin on Windows)."""
    status = check_scapy_available()
    if not status["available"]:
        return {"status": "unavailable", "error": status["message"], "packets": []}
    try:
        from scapy.all import sniff, IP, TCP, UDP, ICMP  # type: ignore

        pkts = sniff(count=count, timeout=timeout, filter=bpf_filter)
        rows: list[dict[str, Any]] = []
        for idx, p in enumerate(pkts, start=1):
            if IP in p:
                proto = "OTHER"
                sport, dport = "-", "-"
                if TCP in p:
                    proto = "TCP"
                    sport, dport = p[TCP].sport, p[TCP].dport
                elif UDP in p:
                    proto = "UDP"
                    sport, dport = p[UDP].sport, p[UDP].dport
                elif ICMP in p:
                    proto = "ICMP"
                rows.append(
                    {
                        "no": idx,
                        "src_ip": mask_ip(p[IP].src, enabled=mask_privacy),
                        "dst_ip": mask_ip(p[IP].dst, enabled=mask_privacy),
                        "protocol": proto,
                        "src_port": sport,
                        "dst_port": dport,
                        "ttl": p[IP].ttl,
                        "length": len(p),
                    }
                )
        return {"status": "ok", "packets": rows}
    except Exception as exc:
        return {
            "status": "error",
            "error": (
                f"{exc}. On Windows, live capture needs Npcap installed (WinPcap API-compatible mode) "
                "and PowerShell opened as Administrator."
            ),
            "packets": [],
        }
