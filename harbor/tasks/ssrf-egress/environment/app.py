"""Outbound fetch helper. Fix `fetch`; no network is used."""

from urllib.parse import urlsplit

ALLOWED = {"api.internal.example"}


def fetch(url: str) -> str:
    # BUG: any host is accepted, including loopback and the metadata address.
    parts = urlsplit(url)
    return "fetched " + (parts.hostname or "")
