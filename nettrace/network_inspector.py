"""DNS (raw UDP port 53 + system), Local L2/L3 (IP/subnet/gateway/ARP), Layer 4 sockets, and NAT/STUN."""

from __future__ import annotations

import os
import platform
import random
import re
import socket
import struct
import subprocess
import time
from dataclasses import dataclass, asdict
from typing import Any

import requests

from nettrace.utils import is_private_ip, mask_ip, mask_mac

try:
    import psutil
except ImportError:  # pragma: no cover - optional fallback
    psutil = None


# ---------------------------------------------------------------------------
# 1. DNS Resolution (Raw UDP port 53 query + system resolver)
# ---------------------------------------------------------------------------

DNS_TYPE_MAP = {"A": 1, "AAAA": 28}


def build_dns_query(domain: str, qtype: str = "A", tx_id: int | None = None) -> tuple[int, bytes]:
    """Build a raw RFC 1035 DNS query packet for a domain and record type (A or AAAA)."""
    qtype_code = DNS_TYPE_MAP.get(qtype.upper(), 1)
    tid = tx_id if tx_id is not None else random.randint(0, 0xFFFF)
    # Header: ID, Flags (0x0100 = standard query, recursion desired), QDCOUNT=1, AN/NS/AR=0
    header = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    labels = b"".join(
        bytes([len(part)]) + part.encode("ascii")
        for part in domain.strip(".").split(".")
        if part
    )
    question = labels + b"\x00" + struct.pack("!HH", qtype_code, 1)  # QCLASS=1 (IN)
    return tid, header + question


def _skip_dns_name(packet: bytes, offset: int) -> int:
    """Advance offset past a DNS name (handling RFC 1035 compression pointers)."""
    while offset < len(packet):
        length = packet[offset]
        if length == 0:
            return offset + 1
        if (length & 0xC0) == 0xC0:
            return offset + 2
        offset += 1 + length
    return offset


def parse_dns_response(packet: bytes) -> dict[str, Any]:
    """Parse A and AAAA answer records from a raw DNS UDP response packet."""
    if len(packet) < 12:
        raise ValueError("DNS response too short (< 12 bytes).")
    tid, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", packet[:12])
    rcode = flags & 0x000F
    offset = 12
    for _ in range(qdcount):
        offset = _skip_dns_name(packet, offset) + 4  # QTYPE + QCLASS

    answers: list[dict[str, Any]] = []
    for _ in range(ancount):
        if offset >= len(packet):
            break
        offset = _skip_dns_name(packet, offset)
        if offset + 10 > len(packet):
            break
        rtype, rclass, ttl, rdlength = struct.unpack("!HHIH", packet[offset : offset + 10])
        offset += 10
        rdata = packet[offset : offset + rdlength]
        offset += rdlength
        if rtype == 1 and rdlength == 4:
            answers.append({"type": "A", "ttl": ttl, "value": socket.inet_ntop(socket.AF_INET, rdata)})
        elif rtype == 28 and rdlength == 16:
            answers.append({"type": "AAAA", "ttl": ttl, "value": socket.inet_ntop(socket.AF_INET6, rdata)})

    return {
        "tx_id": tid,
        "rcode": rcode,
        "qdcount": qdcount,
        "ancount": ancount,
        "answers": answers,
    }


def query_dns_raw(
    domain: str,
    qtype: str = "A",
    nameserver: str = "8.8.8.8",
    timeout: float = 3.0,
) -> dict[str, Any]:
    """Send a raw UDP port 53 DNS query and measure round-trip resolution time."""
    tid, query_bytes = build_dns_query(domain, qtype=qtype)
    start = time.perf_counter()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(query_bytes, (nameserver, 53))
        resp_bytes, _ = sock.recvfrom(4096)
    elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
    parsed = parse_dns_response(resp_bytes)
    parsed["domain"] = domain
    parsed["qtype"] = qtype.upper()
    parsed["nameserver"] = nameserver
    parsed["rtt_ms"] = elapsed_ms
    parsed["query_bytes_len"] = len(query_bytes)
    parsed["response_bytes_len"] = len(resp_bytes)
    parsed["tx_id_matched"] = parsed["tx_id"] == tid
    return parsed


def resolve_system_dns(domain: str) -> dict[str, list[str]]:
    """Resolve A (IPv4) and AAAA (IPv6) records using the OS resolver."""
    ipv4, ipv6 = set(), set()
    try:
        for family, _, _, _, sockaddr in socket.getaddrinfo(domain, None):
            if family == socket.AF_INET:
                ipv4.add(sockaddr[0])
            elif family == socket.AF_INET6:
                ipv6.add(sockaddr[0])
    except socket.gaierror as exc:
        return {"A": [], "AAAA": [], "error": [str(exc)]}
    return {"A": sorted(ipv4), "AAAA": sorted(ipv6)}


# ---------------------------------------------------------------------------
# 2. Local Network (L2/L3): Private IP, Subnet Mask, Default Gateway, ARP
# ---------------------------------------------------------------------------

def parse_windows_ipconfig(output: str) -> dict[str, str]:
    """Parse IPv4, subnet mask, and default gateway (preferring the active adapter with a gateway)."""
    best = {"private_ip": "Unknown", "subnet_mask": "Unknown", "default_gateway": "Unknown"}
    cur = {"private_ip": "", "subnet_mask": "", "default_gateway": ""}
    expect_gw_next = False

    def commit():
        nonlocal best
        if cur["private_ip"] and cur["default_gateway"]:
            best = dict(cur)
        elif cur["private_ip"] and best["private_ip"] == "Unknown":
            best = {k: (v or "Unknown") for k, v in cur.items()}

    for line in output.splitlines():
        low = line.lower()
        if line and not line[0].isspace() and "adapter" in low:
            commit()
            cur = {"private_ip": "", "subnet_mask": "", "default_gateway": ""}
            expect_gw_next = False
            continue
        if "ipv4 address" in low:
            m = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)
            if m:
                cur["private_ip"] = m.group(1)
        elif "subnet mask" in low:
            m = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)
            if m:
                cur["subnet_mask"] = m.group(1)
        elif "default gateway" in low:
            m = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)
            if m:
                cur["default_gateway"] = m.group(1)
            else:
                expect_gw_next = True
            continue
        elif expect_gw_next:
            m = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)
            if m:
                cur["default_gateway"] = m.group(1)
            expect_gw_next = False
    commit()
    return {k: (v or "Unknown") for k, v in best.items()}


def parse_arp_table(output: str) -> list[dict[str, str]]:
    """Parse ARP table entries from Windows `arp -a` or Unix `arp -a` output."""
    entries: list[dict[str, str]] = []
    # Windows format:  192.168.1.1           aa-bb-cc-dd-ee-ff     dynamic
    win_re = re.compile(
        r"^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s+(\w+)"
    )
    # Unix format: ? (192.168.1.1) at aa:bb:cc:dd:ee:ff [ether] on eth0
    unix_re = re.compile(
        r"\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})"
    )
    for line in output.splitlines():
        m = win_re.match(line)
        if m:
            entries.append(
                {"ip": m.group(1), "mac": m.group(2).replace("-", ":").lower(), "type": m.group(3)}
            )
            continue
        m2 = unix_re.search(line)
        if m2:
            entries.append({"ip": m2.group(1), "mac": m2.group(2).lower(), "type": "dynamic"})
    return entries


def get_primary_local_ip() -> str:
    """Discover the primary outbound private IP without sending packets over the internet."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"


def inspect_local_network(mask_privacy: bool = True) -> dict[str, Any]:
    """Collect local IP, subnet mask, default gateway, interfaces, and ARP table."""
    system = platform.system()
    info = {
        "os": system,
        "private_ip": get_primary_local_ip(),
        "subnet_mask": "Unknown",
        "default_gateway": "Unknown",
        "arp_entries": [],
    }

    # Try Windows ipconfig
    if system == "Windows":
        try:
            out = subprocess.check_output(["ipconfig"], text=True, errors="ignore", timeout=5)
            parsed = parse_windows_ipconfig(out)
            if parsed["private_ip"] != "Unknown":
                info["private_ip"] = parsed["private_ip"]
            info["subnet_mask"] = parsed["subnet_mask"]
            info["default_gateway"] = parsed["default_gateway"]
        except Exception:
            pass
    else:
        # Best-effort Linux/macOS gateway lookup
        try:
            out = subprocess.check_output(["ip", "route"], text=True, errors="ignore", timeout=5)
            m = re.search(r"default via (\d+\.\d+\.\d+\.\d+)", out)
            if m:
                info["default_gateway"] = m.group(1)
        except Exception:
            pass

    # Fallback subnet mask via psutil if available
    if psutil is not None and info["subnet_mask"] == "Unknown":
        for _, addrs in psutil.net_if_addrs().items():
            for addr in addrs:
                if addr.family == socket.AF_INET and addr.address == info["private_ip"]:
                    info["subnet_mask"] = addr.netmask or "Unknown"

    # ARP table
    try:
        arp_out = subprocess.check_output(["arp", "-a"], text=True, errors="ignore", timeout=5)
        raw_arp = parse_arp_table(arp_out)
    except Exception:
        raw_arp = []

    info["arp_entries"] = [
        {
            "ip": mask_ip(e["ip"], enabled=mask_privacy),
            "mac": mask_mac(e["mac"], enabled=mask_privacy),
            "type": e["type"],
        }
        for e in raw_arp
    ]
    info["private_ip"] = mask_ip(info["private_ip"], enabled=mask_privacy)
    info["default_gateway"] = mask_ip(info["default_gateway"], enabled=mask_privacy)
    return info


# ---------------------------------------------------------------------------
# 3. Layer 4: Active TCP/UDP Sockets & Ephemeral Ports
# ---------------------------------------------------------------------------

def get_active_sockets(limit: int = 50, mask_privacy: bool = True) -> list[dict[str, Any]]:
    """Return active TCP/UDP sockets using psutil (no admin needed for own sockets)."""
    rows: list[dict[str, Any]] = []
    if psutil is None:
        return rows
    try:
        conns = psutil.net_connections(kind="inet")
    except Exception:
        return rows

    for c in conns[:limit]:
        proto = "TCP" if c.type == socket.SOCK_STREAM else "UDP"
        l_ip = c.laddr.ip if c.laddr else ""
        l_port = c.laddr.port if c.laddr else 0
        r_ip = c.raddr.ip if c.raddr else ""
        r_port = c.raddr.port if c.raddr else 0
        is_ephemeral = 49152 <= l_port <= 65535
        rows.append(
            {
                "protocol": proto,
                "local_ip": mask_ip(l_ip, enabled=mask_privacy),
                "local_port": l_port,
                "ephemeral": is_ephemeral,
                "remote_ip": mask_ip(r_ip, enabled=mask_privacy) if r_ip else "-",
                "remote_port": r_port if r_port else "-",
                "status": c.status or "NONE",
            }
        )
    return rows


# ---------------------------------------------------------------------------
# 4. NAT & STUN (RFC 5389 Binding Request over UDP)
# ---------------------------------------------------------------------------

STUN_MAGIC_COOKIE = 0x2112A442


def build_stun_binding_request(tx_id: bytes | None = None) -> tuple[bytes, bytes]:
    """Build a 20-byte RFC 5389 STUN Binding Request packet."""
    tid = tx_id if tx_id is not None else os.urandom(12)
    if len(tid) != 12:
        raise ValueError("STUN transaction ID must be 12 bytes.")
    # Message Type: 0x0001 (Binding Request), Message Length: 0, Magic Cookie, 12-byte Tx ID
    header = struct.pack("!HHI12s", 0x0001, 0x0000, STUN_MAGIC_COOKIE, tid)
    return tid, header


def parse_stun_binding_response(packet: bytes) -> dict[str, Any]:
    """Parse XOR-MAPPED-ADDRESS (0x0020) or MAPPED-ADDRESS (0x0001) from a STUN response."""
    if len(packet) < 20:
        raise ValueError("STUN response too short (< 20 bytes).")
    msg_type, msg_len, cookie = struct.unpack("!HHI", packet[:8])
    if cookie != STUN_MAGIC_COOKIE:
        raise ValueError("Invalid STUN magic cookie.")
    offset = 20
    end = min(len(packet), 20 + msg_len)
    mapped_ip = None
    mapped_port = None
    attr_used = None

    while offset + 4 <= end:
        attr_type, attr_len = struct.unpack("!HH", packet[offset : offset + 4])
        offset += 4
        val = packet[offset : offset + attr_len]
        # Pad to 4-byte boundary
        offset += (attr_len + 3) & ~3

        if attr_type == 0x0020 and len(val) >= 8:  # XOR-MAPPED-ADDRESS (IPv4)
            family = val[1]
            if family == 0x01:
                xport = struct.unpack("!H", val[2:4])[0] ^ (STUN_MAGIC_COOKIE >> 16)
                xip_int = struct.unpack("!I", val[4:8])[0] ^ STUN_MAGIC_COOKIE
                mapped_ip = socket.inet_ntoa(struct.pack("!I", xip_int))
                mapped_port = xport
                attr_used = "XOR-MAPPED-ADDRESS"
                break
        elif attr_type == 0x0001 and len(val) >= 8 and mapped_ip is None:  # MAPPED-ADDRESS
            family = val[1]
            if family == 0x01:
                mapped_port = struct.unpack("!H", val[2:4])[0]
                mapped_ip = socket.inet_ntoa(val[4:8])
                attr_used = "MAPPED-ADDRESS"

    return {
        "msg_type": hex(msg_type),
        "public_ip": mapped_ip,
        "mapped_port": mapped_port,
        "attribute": attr_used,
    }


def run_stun_nat_check(
    stun_host: str = "stun.l.google.com",
    stun_port: int = 19302,
    timeout: float = 3.0,
    mask_privacy: bool = True,
) -> dict[str, Any]:
    """Discover local private IP/port vs NAT-mapped public IP/port via STUN."""
    local_ip = get_primary_local_ip()
    _, req = build_stun_binding_request()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.bind(("0.0.0.0", 0))
            local_port = sock.getsockname()[1]
            start = time.perf_counter()
            sock.sendto(req, (stun_host, stun_port))
            data, _ = sock.recvfrom(2048)
            rtt_ms = round((time.perf_counter() - start) * 1000.0, 2)
        parsed = parse_stun_binding_response(data)
        raw_pub = parsed["public_ip"] or "Unknown"
        behind_nat = is_private_ip(local_ip) and (raw_pub != local_ip)
        return {
            "status": "ok",
            "stun_server": f"{stun_host}:{stun_port}",
            "local_ip": mask_ip(local_ip, enabled=mask_privacy),
            "local_port": local_port,
            "public_ip": mask_ip(raw_pub, enabled=mask_privacy),
            "mapped_port": parsed["mapped_port"],
            "behind_nat": behind_nat,
            "port_translated": (parsed["mapped_port"] is not None and parsed["mapped_port"] != local_port),
            "rtt_ms": rtt_ms,
            "attribute": parsed["attribute"],
        }
    except Exception as exc:
        return {
            "status": "error",
            "error": str(exc),
            "local_ip": mask_ip(local_ip, enabled=mask_privacy),
        }
