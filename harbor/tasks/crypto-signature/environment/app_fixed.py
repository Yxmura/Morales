"""Token signature."""

import hashlib
import hmac

KEY = bytes(range(32))


def sign(message: str) -> str:
    return hmac.new(KEY, message.encode(), hashlib.sha256).hexdigest()


def verify(message: str, signature: str) -> bool:
    return hmac.compare_digest(sign(message), signature)


def key_bytes() -> int:
    return len(KEY)
