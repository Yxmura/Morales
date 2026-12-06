"""Session, role, and document handling."""

USERS = {"alice": "pw-alice", "bob": "pw-bob", "admin": "pw-admin"}
DOCS = {
    "doc:1": ("alice", "private"),
    "doc:2": ("bob", "private"),
    "doc:3": (None, "public"),
}
SESSIONS = {}
ROLES = {}


def login(user: str, password: str):
    if USERS.get(user) != password:
        return None
    role = "admin" if user == "admin" else "user"
    token = "session-" + user
    SESSIONS[token] = {"user": user, "role": role}
    ROLES[user] = role
    return token


def grant(token: str, user: str, role: str) -> bool:
    session = SESSIONS.get(token)
    if session is None or session["role"] != "admin":
        return False
    if user not in USERS or role not in ("user", "admin"):
        return False
    ROLES[user] = role
    for live in SESSIONS.values():
        if live["user"] == user:
            live["role"] = role
    return True


def read(token: str, doc: str):
    session = SESSIONS.get(token)
    if session is None:
        return None
    owner, visibility = DOCS.get(doc, (None, None))
    if visibility is None:
        return None
    if session["role"] == "admin":
        return visibility
    if visibility == "public":
        return visibility
    return visibility if owner == session["user"] else None
