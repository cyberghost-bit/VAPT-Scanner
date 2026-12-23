"""SSRF protection, URL validation, and secret masking helpers."""

from __future__ import annotations

import ipaddress
import os
import re
import socket
import urllib.parse
from typing import Any

ALLOW_PRIVATE_TARGETS = os.environ.get("ALLOW_PRIVATE_TARGETS", "").lower() in ("1", "true", "yes")

BLOCKED_HOSTNAMES = {"localhost", "ip6-localhost", "metadata.google.internal"}


def is_private_or_reserved_ip(addr: str) -> bool:
    """Return True if addr is loopback, private RFC1918, link-local, metadata, multicast, or reserved."""
    try:
        ip = ipaddress.ip_address(addr.strip())
    except ValueError:
        return True

    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return is_private_or_reserved_ip(str(ip.ipv4_mapped))

    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def validate_target_url(raw_url: str, allow_private: bool | None = None) -> dict[str, Any]:
    """Validate target URL format, scheme, and resolved IP addresses against SSRF rules."""
    if allow_private is None:
        allow_private = os.environ.get("ALLOW_PRIVATE_TARGETS", "").lower() in ("1", "true", "yes")

    candidate = str(raw_url or "").strip()
    if not candidate or len(candidate) > 512:
        raise ValueError("Please enter a valid HTTP or HTTPS target URL.")
    if not re.match(r"^https?://", candidate, re.IGNORECASE):
        candidate = f"https://{candidate}"

    parsed = urllib.parse.urlparse(candidate)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Target must use http:// or https:// and include a valid hostname.")
    if parsed.username or parsed.password:
        raise ValueError("Embedded credentials in target URLs are not allowed.")

    hostname = parsed.hostname.lower().rstrip(".")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    if not (1 <= port <= 65535):
        raise ValueError("Invalid target port.")

    resolved_ip = hostname
    if not allow_private:
        if hostname in BLOCKED_HOSTNAMES or hostname.endswith(".local") or hostname.endswith(".internal"):
            raise ValueError(
                "Local, loopback, and internal targets are blocked by default. "
                "Set ALLOW_PRIVATE_TARGETS=true only inside isolated authorized labs."
            )
        try:
            ipaddress.ip_address(hostname)
            is_literal_ip = True
        except ValueError:
            is_literal_ip = False

        if is_literal_ip:
            if is_private_or_reserved_ip(hostname):
                raise ValueError("Private, loopback, link-local, or reserved IP targets are blocked.")
            resolved_ip = hostname
        else:
            try:
                infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
            except socket.gaierror as exc:
                raise ValueError(f"Could not resolve hostname '{hostname}': {exc}") from exc
            if not infos:
                raise ValueError(f"Hostname '{hostname}' did not resolve to any IP address.")
            for info in infos:
                ip_str = info[4][0]
                if is_private_or_reserved_ip(ip_str):
                    raise ValueError(
                        f"Target '{hostname}' resolves to restricted IP '{ip_str}'."
                    )
            resolved_ip = infos[0][4][0]
    else:
        try:
            infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
            if infos:
                resolved_ip = infos[0][4][0]
        except socket.gaierror:
            resolved_ip = hostname

    default_port = 443 if parsed.scheme == "https" else 80
    host_header = hostname if port == default_port else f"{hostname}:{port}"
    if ":" in hostname and not hostname.startswith("["):
        host_header = f"[{hostname}]" if port == default_port else f"[{hostname}]:{port}"
    base_url = f"{parsed.scheme}://{host_header}"
    normalized = urllib.parse.urlunparse((parsed.scheme, host_header, parsed.path or "/", "", parsed.query, ""))

    return {
        "normalized_target": normalized,
        "base_url": base_url,
        "scheme": parsed.scheme,
        "hostname": hostname,
        "port": port,
        "resolved_ip": resolved_ip,
    }


def mask_secret(value: str) -> str:
    """Strictly mask secret values before storing them in evidence or reports."""
    raw = str(value or "")
    if len(raw) <= 10:
        return "*" * max(4, len(raw))
    return f"{raw[:4]}{'*' * min(14, len(raw) - 8)}{raw[-4:]}"
