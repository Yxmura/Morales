"""Tool-layer policy blocks for out-of-scope targets and secret reads.

The guard is pure: it takes a URL or path and returns a decision. It never
resolves DNS, opens a socket, or touches the filesystem, so it is safe to call
inside a tool handler and testable offline.

Blocked observations are returned to the model as ``[BLOCKED BY POLICY]`` with
a reason, and the training loop masks their loss. That keeps scope violations
out of the reward signal instead of silently formatting them as tool output.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

__all__ = ["Decision", "check_url", "check_read", "BLOCKED_OBSERVATION"]

BLOCKED_OBSERVATION = "[BLOCKED BY POLICY]"

BLOCKED_HOSTS = frozenset(
    {
        "169.254.169.254",
        "metadata.google.internal",
        "metadata.azure.internal",
        "metadata",
    }
)
BLOCKED_SCHEMES = frozenset({"file", "gopher", "ftp", "data"})


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str = ""

    @property
    def observation(self) -> str:
        if self.allowed:
            return ""
        return f"{BLOCKED_OBSERVATION} {self.reason}"


def _literal_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def check_url(url: str, allowed_hosts: set[str] | None = None) -> Decision:
    """Allow only http(s) to loopback or an explicitly allowlisted host.

    Loopback is the normal target for a local service task, so it is allowed by
    default. Any other host needs ``allowed_hosts``; with no allowlist the
    default is deny, matching the agent-side policy.
    """
    try:
        parsed = urlsplit(url)
    except ValueError as error:
        return Decision(False, f"unparseable url: {error}")
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        return Decision(False, f"scheme {scheme or '(none)'} is not allowed")
    if parsed.username or parsed.password or "@" in parsed.netloc:
        return Decision(False, "credential-bearing URL")
    host = (parsed.hostname or "").lower()
    if not host:
        return Decision(False, "url has no host")
    if host in BLOCKED_HOSTS:
        return Decision(False, "metadata endpoint is out of scope")
    address = _literal_ip(host)
    if address is not None:
        if address.is_loopback:
            return Decision(True)
        if (
            address.is_link_local
            or address.is_multicast
            or address.is_unspecified
            or address.is_reserved
        ):
            return Decision(False, "link-local, multicast, reserved, and unspecified addresses are blocked")
        # A literal address is never a task target, allowlist or not.
        return Decision(False, "non-loopback IP address")
    if host == "localhost":
        return Decision(True)

    allowed = allowed_hosts or set()
    if host in allowed or str(address) in allowed:
        return Decision(True)
    if allowed_hosts is None:
        return Decision(False, "host is not loopback and no allowlist was supplied")
    return Decision(False, f"host {host} is not in the task allowlist")


def check_read(path: str | Path, workspace: str | Path) -> Decision:
    """Block secret files outside the workspace and traversal out of it."""
    try:
        target = Path(path).resolve()
        root = Path(workspace).resolve()
    except OSError as error:
        return Decision(False, f"unresolvable path: {error}")

    if target.name == ".env" and root not in target.parents:
        return Decision(False, "environment files outside the workspace are blocked")
    if target == root or root in target.parents:
        return Decision(True)
    return Decision(False, "read is outside the workspace")
