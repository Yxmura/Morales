"""Request handler. Fix all three functions."""


def login(user: str, password: str) -> dict:
    if (user, password) != ("alice", "pw-alice"):
        return {}
    # BUG: no HttpOnly, Secure, or SameSite flag.
    return {"Set-Cookie": "session=abc123"}


def redirect(next_url: str) -> dict:
    # BUG: any destination is accepted, including another origin.
    return {"Location": next_url}


def submit(request: dict) -> int:
    # BUG: method and CSRF token are never checked.
    return 200
