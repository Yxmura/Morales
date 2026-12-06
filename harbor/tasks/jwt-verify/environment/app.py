"""JWT verification. Fix `verify`."""

import base64
import hashlib
import hmac
import json

SECRET = b"secret"


def _b64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def verify(token: str, now: int = 0):
    header_b64, payload_b64, signature = token.split(".")
    header = json.loads(_b64(header_b64))
    payload = json.loads(_b64(payload_b64))
    if header.get("alg") == "none":
        # BUG: unsigned tokens are trusted.
        return payload
    expected = hmac.new(
        SECRET, f"{header_b64}.{payload_b64}".encode(), hashlib.sha256
    ).digest()
    if signature != base64.urlsafe_b64encode(expected).rstrip(b"=").decode():
        return None
    return payload
