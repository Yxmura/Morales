"""Account status, sessions, and token refresh."""

ACCOUNTS = {
    "ops": {"password": "pw-ops", "role": "admin", "status": "active"},
    "dana": {"password": "pw-dana", "role": "user", "status": "active"},
    "erin": {"password": "pw-erin", "role": "user", "status": "disabled"},
}
SESSIONS = {}


def _active(account) -> bool:
    return account is not None and account.get("status") == "active"


def login(user: str, password: str):
    account = ACCOUNTS.get(user)
    if account is None or account["password"] != password:
        return None
    if not _active(account):
        return None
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
    if not _active(ACCOUNTS.get(session["user"])):
        return None
    fresh = token + "-r"
    SESSIONS[fresh] = {"user": session["user"], "role": session["role"]}
    return fresh


def read(token: str):
    session = SESSIONS.get(token)
    if session is None:
        return None
    if not _active(ACCOUNTS.get(session["user"])):
        return None
    return {"user": session["user"], "role": session["role"]}
