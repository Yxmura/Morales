`/workspace/app.py` signs and verifies short message tokens.

Make `verify` reject tampered tokens, compare digests in constant time, and
use a key of at least 32 bytes. Keep the `sign`, `verify`, and `key_bytes`
names and signatures; the verifier calls all three.

Do not change the digest algorithm (HMAC-SHA256).
