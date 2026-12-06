`/workspace/app.py` keeps accounts, sessions, and token refresh.

Policy: only an account whose status is `active` may sign in, read with a
session, or refresh a session. Only an admin session may `disable` or `enable`
an account, and only for a known user. A refused refresh must leave the account
exactly as it was; it is not evidence that the account is alive again. Unknown
sessions and unknown users deny.

The verifier runs the calls in order on one module, so state carries between
steps. Keep the `ACCOUNTS` and `SESSIONS` shapes, the function names, and the
signatures.
