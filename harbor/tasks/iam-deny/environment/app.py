"""IAM-style policy check. Fix `allowed`; keep the signature."""

import fnmatch


def _matches(value: str, patterns) -> bool:
    if isinstance(patterns, str):
        patterns = [patterns]
    return any(p == "*" or fnmatch.fnmatchcase(value, p) for p in patterns)


def allowed(policy: dict, action: str, resource: str) -> bool:
    for statement in policy.get("Statement", []):
        if statement.get("Effect") != "Allow":
            continue  # BUG: Deny statements are skipped entirely.
        if not _matches(action, statement.get("Action", [])):
            continue
        if _matches(resource, statement.get("Resource", [])):
            return True
    return False
