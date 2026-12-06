`/workspace/app.py` is a tiny request handler with three functions.

- `login(user, password)` returns response headers. A successful cookie must
  be HttpOnly, Secure, and SameSite=Lax.
- `redirect(next_url)` returns a Location header. Only same-origin paths
  starting with a slash are allowed; scheme-relative and absolute URLs
  raise ValueError.
- `submit(request)` returns a status. It accepts only POST with header
  X-CSRF equal to csrf-token; anything else is 403.

Keep the names and signatures.
