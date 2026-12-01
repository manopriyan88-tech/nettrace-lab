"""Shared helpers: privacy masking, IP classification, and formatting utilities."""

from __future__ import annotations

import ipaddress
import re
from typing import Any

MAC_RE = re.compile(r"(?i)\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def is_private_ip(ip_str: str) -> bool:
    """Return True if ip_str is a valid RFC 1918 / private / loopback / link-local IP."""
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
        return bool(ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local)
    except ValueError:
        return False


def is_valid_ip(ip_str: str) -> bool:
    """Return True if ip_str is a valid IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(ip_str.strip())
        return True
    except ValueError:
        return False


def mask_ip(ip_str: str, enabled: bool = True) -> str:
    """Mask an IP address for privacy-safe screenshots and demos."""
    if not enabled or not ip_str or ip_str in ("*", "N/A", "Unknown"):
        return ip_str
    clean = ip_str.strip()
    try:
        ip_obj = ipaddress.ip_address(clean)
    except ValueError:
        return ip_str
    if isinstance(ip_obj, ipaddress.IPv4Address):
        if ip_obj.is_loopback:
            return clean
        if ip_obj.is_private:
            parts = clean.split(".")
            return f"{parts[0]}.{parts[1]}.x.x"
        return "<PUBLIC_IP>"
    # IPv6
    if ip_obj.is_loopback:
        return clean
    return "<PRIVATE_IPV6>" if ip_obj.is_private else "<PUBLIC_IPV6>"


def mask_mac(mac_str: str, enabled: bool = True) -> str:
    """Mask a MAC address to a placeholder for privacy-safe output."""
    if not enabled or not mac_str:
        return mac_str
    if MAC_RE.search(mac_str):
        return MAC_RE.sub("aa:bb:cc:dd:ee:ff", mac_str)
    return mac_str


def sanitize_text(text: str, enabled: bool = True) -> str:
    """Mask IPv4 and MAC addresses inside arbitrary text blocks."""
    if not enabled or not text:
        return text
    out = MAC_RE.sub("aa:bb:cc:dd:ee:ff", text)
    out = IPV4_RE.sub(lambda m: mask_ip(m.group(0), enabled=True), out)
    return out


def safe_float(value: Any, default: float | None = None) -> float | None:
    """Convert value to float, returning default on failure."""
    try:
        return float(value)
    except (TypeError, ValueError):
        return default
