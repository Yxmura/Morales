"""IAM-style policy check."""

import fnmatch


def _matches(value: str, patterns) -> bool:
    if isinstance(patterns, str):
        patterns = [patterns]
    return any(p == "*" or fnmatch.fnmatchcase(value, p) for p in patterns)


def allowed(policy: dict, action: str, resource: str) -> bool:
    allow = False
    for statement in policy.get("Statement", []):
        if not _matches(action, statement.get("Action", [])):
            continue
        if not _matches(resource, statement.get("Resource", [])):
            continue
        if statement.get("Effect") == "Deny":
            return False
        if statement.get("Effect") == "Allow":
            allow = True
    return allow
