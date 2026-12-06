"""Document access policy. Fix `can`; keep the signature."""

PUBLIC = {"doc:1"}
OWNERS = {"doc:1": "alice", "doc:2": "bob", "doc:3": "carol"}


def can(actor: str, action: str, resource: str) -> bool:
    if action not in ("read", "write", "delete"):
        return False
    if actor == "admin":
        return True
    # BUG: every signed-in user can read any resource.
    return action == "read"
