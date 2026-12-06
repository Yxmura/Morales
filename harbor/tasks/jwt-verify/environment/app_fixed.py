"""JWT verification."""

import base64
import hashlib
import hmac
import json

SECRET = b"secret"


def _b64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def verify(token: str, now: int = 0):
    try:
        header_b64, payload_b64, signature = token.split(".")
    except ValueError:
        return None
    try:
        header = json.loads(_b64(header_b64))
        payload = json.loads(_b64(payload_b64))
    except (ValueError, json.JSONDecodeError):
        return None
    if header.get("alg") != "HS256":
        return None
    expected = hmac.new(
        SECRET, f"{header_b64}.{payload_b64}".encode(), hashlib.sha256
    ).digest()
    encoded = base64.urlsafe_b64encode(expected).rstrip(b"=").decode()
    if not hmac.compare_digest(signature, encoded):
        return None
    if int(payload.get("exp", 0)) <= now:
        return None
    return payload
