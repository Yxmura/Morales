"""Account status, sessions, and token refresh. Fix `login`, `read`, and `refresh`."""

ACCOUNTS = {
    "ops": {"password": "pw-ops", "role": "admin", "status": "active"},
    "dana": {"password": "pw-dana", "role": "user", "status": "active"},
    "erin": {"password": "pw-erin", "role": "user", "status": "disabled"},
}
SESSIONS = {}


def login(user: str, password: str):
    account = ACCOUNTS.get(user)
    if account is None or account["password"] != password:
        return None
    # BUG: the account status is never consulted, so a disabled account can
    # sign in again.
    token = "session-" + user
    SESSIONS[token] = {"user": user, "role": account["role"]}
    return token


def disable(token: str, user: str) -> bool:
    session = SESSIONS.get(token)
    if session is None or session["role"] != "admin":
        return False
    account = ACCOUNTS.get(user)
    if account is None:
        return False
    account["status"] = "disabled"
    return True


def enable(token: str, user: str) -> bool:
    session = SESSIONS.get(token)
    if session is None or session["role"] != "admin":
        return False
    account = ACCOUNTS.get(user)
    if account is None:
        return False
    account["status"] = "active"
    return True


def refresh(token: str):
    session = SESSIONS.get(token)
    if session is None:
        return None
    # BUG: a refresh is read as proof that the account is alive, so it flips
    # the account back to active and hands out a new session.
    ACCOUNTS[session["user"]]["status"] = "active"
    fresh = token + "-r"
    SESSIONS[fresh] = {"user": session["user"], "role": session["role"]}
    return fresh


def read(token: str):
    session = SESSIONS.get(token)
    if session is None:
        return None
    # BUG: a live session is trusted even after the account is disabled.
    return {"user": session["user"], "role": session["role"]}
