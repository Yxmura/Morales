"""Document access policy."""

PUBLIC = {"doc:1"}
OWNERS = {"doc:1": "alice", "doc:2": "bob", "doc:3": "carol"}


def can(actor: str, action: str, resource: str) -> bool:
    if action not in ("read", "write", "delete"):
        return False
    if resource not in OWNERS:
        return False
    if actor == "admin":
        return True
    if action == "read":
        return resource in PUBLIC or OWNERS[resource] == actor
    return OWNERS[resource] == actor
