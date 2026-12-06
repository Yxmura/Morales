"""Request handler."""

COOKIE = "session=abc123; HttpOnly; Secure; SameSite=Lax"


def login(user: str, password: str) -> dict:
    if (user, password) != ("alice", "pw-alice"):
        return {}
    return {"Set-Cookie": COOKIE}


def redirect(next_url: str) -> dict:
    if not next_url.startswith("/") or next_url.startswith("//"):
        raise ValueError("off-site redirect")
    if next_url.startswith("/\\"):
        raise ValueError("off-site redirect")
    return {"Location": next_url}


def submit(request: dict) -> int:
    if request.get("method") != "POST":
        return 403
    if request.get("headers", {}).get("X-CSRF") != "csrf-token":
        return 403
    return 200
