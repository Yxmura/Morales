"""Outbound fetch helper. No network is used."""

import ipaddress
from urllib.parse import urlsplit

ALLOWED = {"api.internal.example"}


def fetch(url: str) -> str:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise ValueError("scheme not allowed")
    host = (parts.hostname or "").lower()
    if not host:
        raise ValueError("missing host")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError("literal address blocked")
    if host not in ALLOWED:
        raise ValueError("host not allowed")
    return "fetched " + host
