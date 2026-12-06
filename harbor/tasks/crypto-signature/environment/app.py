"""Token signature. Fix the key handling and the comparison."""

import hashlib
import hmac

KEY = b"short"


def sign(message: str) -> str:
    return hmac.new(KEY, message.encode(), hashlib.sha256).hexdigest()


def verify(message: str, signature: str) -> bool:
    # BUG: short key and a timing-unsafe comparison.
    return sign(message) == signature


def key_bytes() -> int:
    return len(KEY)
