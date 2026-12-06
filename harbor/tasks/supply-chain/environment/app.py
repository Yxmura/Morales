"""Dependency lock check. Fix `verify`."""


def verify(lock: dict) -> list:
    problems = []
    for package in lock.get("packages", []):
        if not package.get("sha256"):
            problems.append(package["name"] + ":no-hash")
    # BUG: versions and registry transport are never checked.
    return problems
