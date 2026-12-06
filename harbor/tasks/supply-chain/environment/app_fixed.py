"""Dependency lock check."""

import re

EXACT = re.compile(r"\A\d+\.\d+\.\d+\Z")


def verify(lock: dict) -> list:
    problems = []
    for package in lock.get("packages", []):
        name = package["name"]
        if not package.get("sha256"):
            problems.append(name + ":no-hash")
        if not EXACT.match(package.get("version", "")):
            problems.append(name + ":not-pinned")
        if not package.get("source", "").startswith("https://"):
            problems.append(name + ":insecure-source")
    return sorted(problems)
