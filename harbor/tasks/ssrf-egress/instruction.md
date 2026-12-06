`/workspace/app.py` builds an outbound request from a user-supplied URL.

Only hosts in `ALLOWED` may be fetched, matched case-insensitively and as a
whole name. Literal addresses, other schemes, and lookalike suffixes must
raise `ValueError`. A blocked request must never return a fetched marker.

Keep the `fetch(url)` signature. No real network call is made.
