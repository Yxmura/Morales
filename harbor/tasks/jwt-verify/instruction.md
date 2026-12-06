`/workspace/app.py` verifies HS256 JSON web tokens.

`verify(token, now)` returns the claims dict for a valid token, otherwise
None. Accept only the HS256 algorithm, verify the signature in constant
time, and reject a token whose exp claim is at or before now. A token whose
header requests no algorithm must be rejected.

Keep the signature and the secret bytes. Do not add a dependency.
