"""Bridge between the Pi agent and a Harbor session server (v2 API).

The bridge is transport-only and deliberately does not embed a task, a model,
or privileged material. Observations returned to the agent pass through the
host-side sanitizer so untrusted tool output cannot be interpreted as
instructions. The default endpoint is a non-routable placeholder.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping, MutableMapping

from pi_harness.dispatcher import BudgetMix, auth_rule_for, repair_param_dict as _repair_tool_args
from pi_harness.dispatcher import format_tool_output, tool_error_json, tool_error_result
from pi_harness.scope_guard import check_url as _check_url
from pi_harness.training_tools import LEAN_TRAINING_TOOLS, is_blocked_path, lean_tool_specs

logger = logging.getLogger(__name__)

__all__ = [
    "SessionServerConfig",
    "HarborSessionBridge",
    "PiHarborBridge",
    "SessionServerError",
    "repair_param_dict",
    "inject_action_budget",
    "ScopeDecision",
    "scope_check",
    "run",
    "BudgetMix",
    "tool_error_result",
    "tool_error_json",
    "format_tool_output",
    "pi_rpc_command",
    "session_completions_url",
    "LEAN_TRAINING_TOOLS",
    "lean_tool_specs",
    "is_blocked_path",
]

_PLACEHOLDER_URL = "http://<CPU_D3_INTERNAL_IP>:8080"
# Placeholder only: never rendered into a real endpoint by this public scaffold.
_RUN_PLACEHOLDER_URL = "http://<CPU_D3_INTERNAL_IP>:11000"
_TOKEN = os.environ.get("HARBOR_SESSION_TOKEN", "")

# Wrapper keys emitted by the deepseekv4 tool-call parser (sglang #38924,
# vllm #41801). Repairing them is pure data normalization: no evaluation.
_LOCALHOST_NAMES = frozenset({"localhost", "localhost.localdomain"})
_COMPLETIONS_PATH = "/v1/chat/completions"


@dataclass(frozen=True)
class SessionServerConfig:
    """Connection settings for the Harbor v2 session server."""

    base_url: str = field(
        default_factory=lambda: os.environ.get("AGENT_SERVER_URL", _PLACEHOLDER_URL)
    )
    api_version: str = "v2"
    token: str = field(default_factory=lambda: _TOKEN)
    timeout_s: float = 20.0
    max_retries: int = 2
    retry_base_delay: float = 0.2

    def validate(self) -> None:
        if not self.base_url.startswith(("http://", "https://")):
            raise ValueError("base_url must be an http(s) URL")
        if "<" in self.base_url:
            raise ValueError("base_url contains an unrendered placeholder")
        if self.timeout_s <= 0:
            raise ValueError("timeout_s must be positive")

    @property
    def headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json", "Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers


def _redact(url: str) -> str:
    """Strip userinfo and query values from a URL before logging."""
    from urllib.parse import urlsplit, urlunsplit

    parts = urlsplit(url)
    host = parts.hostname or ""
    if parts.port:
        host = f"{host}:{parts.port}"
    netloc = host
    if parts.username:
        netloc = f"<redacted>@{netloc}"
    return urlunsplit((parts.scheme, netloc, parts.path, "", ""))


def _validate_identifier(value: str, label: str) -> None:
    """Reject path-like identifiers before interpolating them into a URL."""
    if (
        not isinstance(value, str)
        or not 1 <= len(value) <= 128
        or ".." in value
        or any(ch in value for ch in "/\\")
        or not all(ch.isalnum() or ch in "-_.:" for ch in value)
    ):
        raise ValueError(f"{label} must be a simple identifier")


class SessionServerError(RuntimeError):
    """Raised for non-success responses or transport failure."""


class HarborSessionBridge:
    """Async client for the Harbor v2 session lifecycle.

    A transport object may be injected for tests; it must expose an async
    ``request(method, url, *, headers, json, timeout)`` method returning an
    object with ``status_code`` and ``json()``. In production ``httpx`` is used.
    """

    def __init__(
        self,
        config: SessionServerConfig | None = None,
        *,
        transport: Any | None = None,
        sanitize: bool = True,
    ) -> None:
        self.config = config or SessionServerConfig()
        self._transport = transport
        self.sanitize = sanitize

    def _endpoint(self, path: str) -> str:
        return f"{self.config.base_url.rstrip('/')}/{self.config.api_version}/{path.lstrip('/')}"

    def _get_transport(self) -> Any:
        if self._transport is not None:
            return self._transport
        try:
            import httpx  # type: ignore[import-not-found]
        except ImportError as exc:  # pragma: no cover - optional dependency
            raise RuntimeError("httpx is required for live Harbor transport") from exc
        return httpx.AsyncClient()

    def _clean(self, text: str) -> str:
        if not self.sanitize:
            return text
        try:
            from pi_harness.sanitizer import sanitize_untrusted
        except ModuleNotFoundError:  # direct-script execution
            sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
            try:
                from pi_harness.sanitizer import sanitize_untrusted
            except ModuleNotFoundError:  # pragma: no cover - missing package
                logger.warning("sanitizer unavailable; returning raw observation text")
                return text
        return sanitize_untrusted(text).text

    async def _request(
        self, method: str, path: str, *, payload: Mapping[str, Any] | None = None
    ) -> dict[str, Any]:
        try:
            self.config.validate()
        except ValueError as exc:
            raise SessionServerError(str(exc)) from exc
        transport = self._get_transport()
        owns_transport = self._transport is None
        url = self._endpoint(path)
        delay = self.config.retry_base_delay
        last_error: Exception | None = None
        try:
            for attempt in range(self.config.max_retries + 1):
                try:
                    response = await transport.request(
                        method,
                        url,
                        headers=self.config.headers,
                        json=dict(payload) if payload is not None else None,
                        timeout=self.config.timeout_s,
                    )
                except Exception as exc:  # noqa: BLE001 - transport boundary
                    last_error = exc
                    logger.warning(
                        "Harbor %s %s failed (attempt %d): %s",
                        method,
                        _redact(url),
                        attempt + 1,
                        type(exc).__name__,
                    )
                else:
                    if 200 <= response.status_code < 300:
                        body = response.json()
                        return body if isinstance(body, dict) else {"value": body}
                    last_error = SessionServerError(
                        f"HTTP {response.status_code} from {_redact(url)}"
                    )
                    if response.status_code < 500:
                        break
                if attempt < self.config.max_retries:
                    await asyncio.sleep(delay)
                    delay *= 2
            raise SessionServerError(str(last_error))
        finally:
            if owns_transport and hasattr(transport, "aclose"):
                await transport.aclose()

    async def health(self) -> dict[str, Any]:
        """Return server health metadata."""
        return await self._request("GET", "health")

    async def create_session(
        self,
        task_id: str,
        *,
        agent_config: Mapping[str, Any] | None = None,
        network_mode: str = "none",
    ) -> dict[str, Any]:
        """Create a session for an explicitly identified local task.

        ``network_mode`` defaults to ``none``; the server is expected to reject
        anything broader unless separately authorized.
        """
        _validate_identifier(task_id, "task_id")
        return await self._request(
            "POST",
            "sessions",
            payload={
                "task_id": task_id,
                "agent_config": dict(agent_config or {}),
                "network_mode": network_mode,
            },
        )

    async def step(
        self, session_id: str, action: Mapping[str, Any]
    ) -> dict[str, Any]:
        """Send one agent action and return a sanitized observation."""
        _validate_identifier(session_id, "session_id")
        result = await self._request(
            "POST", f"sessions/{session_id}/steps", payload=dict(action)
        )
        return self._sanitize_payload(result)

    async def transcript(self, session_id: str) -> dict[str, Any]:
        """Fetch a session transcript with untrusted text sanitized."""
        _validate_identifier(session_id, "session_id")
        result = await self._request("GET", f"sessions/{session_id}/transcript")
        return self._sanitize_payload(result)

    async def close_session(self, session_id: str) -> dict[str, Any]:
        """Close and release a session."""
        _validate_identifier(session_id, "session_id")
        return await self._request("POST", f"sessions/{session_id}/close")

    def _sanitize_payload(self, value: Any) -> Any:
        """Recursively sanitize string leaves in a server payload."""
        if isinstance(value, str):
            return self._clean(value)
        if isinstance(value, list):
            return [self._sanitize_payload(v) for v in value]
        if isinstance(value, MutableMapping):
            return {k: self._sanitize_payload(v) for k, v in value.items()}
        return value


# Alias used by the Pi integration.
PiHarborBridge = HarborSessionBridge


def repair_param_dict(value: Any, *, _depth: int = 0) -> Any:
    """Recursively unwrap spurious tool-call wrapper dictionaries.

    Delegates to :func:`pi_harness.dispatcher.repair_param_dict`, which owns
    the single implementation and bounds hostile nesting. Wrapper layers are
    removed, JSON strings are decoded with ``json.loads`` only, and nested
    mappings/lists are repaired. Nothing is evaluated or executed.
    """
    return _repair_tool_args(value, _depth=_depth)


def inject_action_budget(text: str, action_index: int, total_actions: int) -> str:
    """Prepend a literal action-budget marker to an observation string.

    Args:
        text: Observation or prompt text.
        action_index: Current zero-based action index (non-negative int).
        total_actions: Total number of actions in the budget (non-negative int).

    Returns:
        ``"[Action <action_index> / <total_actions> remaining]\\n" + text``.

    Raises:
        ValueError: If the indices are not non-negative integers, or ``text``
            is not a string.
    """
    for name, number in (
        ("action_index", action_index),
        ("total_actions", total_actions),
    ):
        if isinstance(number, bool) or not isinstance(number, int) or number < 0:
            raise ValueError(f"{name} must be a non-negative integer")
    if not isinstance(text, str):
        raise ValueError("text must be a string")
    marker = f"[Action {action_index} / {total_actions} remaining]"
    return f"{marker}\n{text}"


def pi_rpc_command() -> tuple[str, ...]:
    """Argv for the Pi agent in RPC mode (``earendil-works/pi --mode rpc``).

    This only names the command a live private runner would spawn; nothing is
    executed by the public scaffold.
    """
    return ("earendil-works/pi", "--mode", "rpc")


def session_completions_url(session_url: str) -> str:
    """Resolve a session base URL to its OpenAI completions endpoint."""
    if not isinstance(session_url, str) or not session_url:
        raise ValueError("session_url must be a non-empty string")
    base = session_url.rstrip("/")
    return base if _COMPLETIONS_PATH in base else base + _COMPLETIONS_PATH


@dataclass(frozen=True)
class ScopeDecision:
    """Neutral verdict from the host-side scope gate.

    ``loss_mask=0`` marks content that must not contribute to training loss
    (blocked, out-of-scope, or credential-bearing content).
    """

    allowed: bool = False
    reason: str = "denied by default"
    loss_mask: int = 0


def _sanitize_text(text: str) -> tuple[str, tuple[str, ...]]:
    """Sanitize untrusted text, returning ``(text, flags)``.

    Keeps the direct-script import bootstrap used by ``HarborSessionBridge``.
    If the sanitizer package is unavailable, the raw text is returned with no
    flags; the caller's default-deny scope policy still applies to targets.
    """
    try:
        from pi_harness.sanitizer import sanitize_untrusted
    except ModuleNotFoundError:  # direct-script execution
        sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
        try:
            from pi_harness.sanitizer import sanitize_untrusted
        except ModuleNotFoundError:  # pragma: no cover - missing package
            logger.warning("sanitizer unavailable; using raw untrusted text")
            return text, ()
    result = sanitize_untrusted(text)
    return result.text, tuple(result.flags)


def _deny(reason: str) -> ScopeDecision:
    return ScopeDecision(allowed=False, reason=reason, loss_mask=0)


def _allow(reason: str) -> ScopeDecision:
    return ScopeDecision(allowed=True, reason=reason, loss_mask=1)


def _normalize_allow_hosts(allow_hosts: Iterable[str]) -> frozenset[str]:
    """Normalize explicitly allowlisted local hostnames/IPs (no ports)."""
    hosts: set[str] = set()
    for host in allow_hosts or ():
        if not isinstance(host, str):
            continue
        cleaned = host.strip().lower().rstrip(".")
        if cleaned:
            hosts.add(cleaned)
    return frozenset(hosts)


def scope_check(
    target: str | Mapping[str, Any] | None = None,
    *,
    url: str | None = None,
    path: str | None = None,
    action: str | None = None,
    allow_hosts: Iterable[str] = (),
    frozen: bool = True,
) -> ScopeDecision:
    """Decide whether a target URL/path/action is in the local allowed scope.

    Policy is deny-by-default: only loopback hosts (``127.0.0.0/8``, ``::1``,
    ``localhost``) and hosts explicitly supplied in ``allow_hosts`` are allowed.
    Internet hosts, RFC1918 addresses not explicitly allowlisted, link-local
    ``169.254.0.0/16`` / ``fe80::/10`` targets, credential-bearing URLs, and
    untrusted text flagged by the sanitizer are denied with ``loss_mask=0``.

    This is a neutral, host-side check: it performs no DNS lookup, connection,
    or command execution, and it never logs raw URLs or credentials.

    Args:
        target: URL string, bare path, or mapping with ``url``/``target``/
            ``path``/``action`` keys.
        url: Alias for a URL target supplied as a keyword argument.
        path: Optional explicit path component.
        action: Optional untrusted action label (sanitized, never executed).
        allow_hosts: Extra local hostnames/IPs to allow explicitly.

    Returns:
        A :class:`ScopeDecision` with ``loss_mask=1`` only when allowed.
    """
    raw_url = ""
    raw_path = ""
    raw_action = ""
    if isinstance(target, Mapping):
        for key in ("url", "target", "endpoint"):
            if isinstance(target.get(key), str):
                raw_url = target[key]
                break
        if isinstance(target.get("path"), str):
            raw_path = target["path"]
        for key in ("action", "tool", "name"):
            if isinstance(target.get(key), str):
                raw_action = target[key]
                break
    elif isinstance(target, str):
        raw_url = target
    if url is not None:
        raw_url = url if isinstance(url, str) else ""
    if path is not None:
        raw_path = path
    if action is not None:
        raw_action = action
    if not isinstance(raw_url, str):
        raw_url = ""
    if not isinstance(raw_path, str):
        raw_path = ""
    if not isinstance(raw_action, str):
        raw_action = ""

    # Sanitize every untrusted string before it influences a decision.
    clean_url, url_flags = _sanitize_text(raw_url)
    _clean_path, path_flags = _sanitize_text(raw_path)
    _clean_action, action_flags = _sanitize_text(raw_action)
    flags = set(url_flags) | set(path_flags) | set(action_flags)
    if "credential_redacted" in flags:
        return _deny("denied: credential-bearing or secret-shaped text")
    if "instruction_marker_quoted" in flags:
        return _deny("denied: untrusted instruction markers in target")
    if ".." in raw_path or "\x00" in raw_path or "\\" in raw_path:
        return _deny("denied: unsafe path component")
    # Tool-layer bundle blocks: .git is purged, tests/ mount only post-freeze.
    _url_path = ""
    if clean_url and "://" in clean_url:
        from urllib.parse import urlsplit as _urlsplit

        _url_path = _urlsplit(clean_url).path or ""
    elif clean_url and "/" in clean_url.strip():
        # Scheme-less host/path targets carry the same bundle paths.
        _url_path = "/" + clean_url.strip().split("/", 1)[1]
    if is_blocked_path(raw_path or _url_path, frozen=frozen):
        return _deny("denied: .git/tests bundle path is blocked at the tool layer")

    if clean_url:
        probe = clean_url.strip()
        if "://" in probe:
            decision = _check_url(probe, _normalize_allow_hosts(allow_hosts))
            if not decision.allowed:
                return _deny(f"denied: {decision.reason}")
            return _allow("allowed: http(s) target")
        if probe.startswith("/"):
            return _allow("allowed: local path target")
        decision = _check_url(f"http://{probe}", _normalize_allow_hosts(allow_hosts))
        if not decision.allowed:
            return _deny(f"denied: {decision.reason}")
        return _allow(f"allowed: loopback host ({probe.split('/', 1)[0]})")
    if raw_path:
        return _allow("allowed: local path target")
    return _deny("denied: no target supplied (default deny)")


def _extract_assistant_message(body: Mapping[str, Any]) -> dict[str, Any]:
    """Extract the assistant message from an OpenAI-compatible response."""
    choices = body.get("choices")
    if isinstance(choices, (list, tuple)) and choices:
        first = choices[0]
        if isinstance(first, Mapping):
            message = first.get("message")
            if isinstance(message, Mapping):
                return dict(message)
    message = body.get("message")
    if isinstance(message, Mapping):
        return dict(message)
    if isinstance(body.get("content"), str):
        return {"role": "assistant", "content": body["content"]}
    return {"role": "assistant", "content": ""}


_TOOL_CONTAINER_KEYS = frozenset(
    {"tool_results", "tool_result", "tool_output", "tools", "observations"}
)
_ENTRY_TEXT_KEYS = frozenset(
    {"observation", "tool_result", "tool_output", "output", "content", "text", "result"}
)
_ENTRY_TARGET_KEYS = frozenset({"url", "target", "endpoint", "path", "host"})


def _iter_tool_entries(
    value: Any, *, parent_key: str | None = None
) -> Iterable[Mapping[str, Any]]:
    """Yield tool-result mappings found in a response payload."""
    if isinstance(value, Mapping):
        keys = set(value)
        is_tool = (
            value.get("role") == "tool"
            or parent_key in _TOOL_CONTAINER_KEYS
            or bool(keys & {"observation", "tool_result", "tool_output"})
            or (
                bool(keys & _ENTRY_TEXT_KEYS)
                and bool(keys & _ENTRY_TARGET_KEYS)
            )
        )
        if is_tool:
            yield value
        for key, child in value.items():
            yield from _iter_tool_entries(child, parent_key=key)
    elif isinstance(value, (list, tuple)):
        for child in value:
            yield from _iter_tool_entries(child, parent_key=parent_key)


def _entry_text(entry: Mapping[str, Any]) -> str:
    """Pick the untrusted text field of a tool result."""
    for key in ("observation", "tool_result", "tool_output", "output", "content", "text", "result"):
        value = entry.get(key)
        if isinstance(value, str):
            return value
    return ""


def _entry_target(entry: Mapping[str, Any]) -> str | None:
    """Pick the target URL/path of a tool result, if any."""
    for key in ("url", "target", "endpoint", "path", "host"):
        value = entry.get(key)
        if isinstance(value, str) and value:
            return value
    return None


async def run(
    session_url: str = _RUN_PLACEHOLDER_URL,
    payload: Mapping[str, Any] | None = None,
    *,
    action_index: int = 0,
    total_actions: int = 0,
    transport: Any | None = None,
    allow_hosts: Iterable[str] = (),
    timeout_s: float | None = None,
    category: str | None = None,
    budget_mix: BudgetMix | None = None,
    **_: Any,
) -> dict[str, Any]:
    """Call an OpenAI-compatible ``/v1/chat/completions`` session endpoint.

    The outbound JSON payload is normalized with :func:`repair_param_dict`.
    Tool results are sanitized and gated with :func:`scope_check`; blocked
    content receives ``loss_mask=0``. The observation handed back to the agent
    is prefixed with the action-budget marker from :func:`inject_action_budget`.

    Headers and tokens are never logged; URLs are redacted before any log line.
    A transport may be injected for tests (same interface as
    :class:`HarborSessionBridge`); otherwise ``httpx`` is imported lazily.

    Args:
        session_url: Base session-server URL (placeholder by default).
        payload: OpenAI-compatible chat-completions request body.
        action_index: Current action index for the budget marker.
        total_actions: Total budget for the marker.
        transport: Optional injected async transport.
        allow_hosts: Extra hosts explicitly allowed by the scope gate.
        timeout_s: Request timeout in seconds.
        category: Optional registry category. Authorization categories get the
            auth-invariant rule prepended as a system message.
        budget_mix: Optional :class:`BudgetMix`; when given, the observation
            is prefixed ``[Action t / N remaining]`` from the mix budget.

    Returns:
        Dict with ``assistant_message`` (sanitized), ``observation`` (with
        budget marker), aggregate ``loss_mask``, and per-result scope metadata.

    Raises:
        ValueError: For invalid arguments.
        SessionServerError: For a non-success response or invalid live target.
    """
    if not isinstance(session_url, str) or not session_url:
        raise ValueError("session_url must be a non-empty string")
    if payload is None or not isinstance(payload, Mapping):
        raise ValueError("payload must be a mapping")
    timeout = 20.0 if timeout_s is None else float(timeout_s)
    if timeout <= 0:
        raise ValueError("timeout_s must be positive")

    repaired = repair_param_dict(payload)
    if not isinstance(repaired, Mapping):
        raise ValueError("payload must repair to a mapping")

    rule = auth_rule_for(category) if category else None
    if rule:
        data = dict(repaired)
        messages = data.get("messages")
        if isinstance(messages, list):
            data["messages"] = [{"role": "system", "content": rule}, *messages]
        repaired = data

    url = session_completions_url(session_url)
    headers = {"Accept": "application/json", "Content-Type": "application/json"}

    owns_client = False
    client: Any = transport
    if client is None:
        # Live transport must stay within the neutral local scope.
        decision = scope_check(session_url, allow_hosts=allow_hosts)
        if not decision.allowed:
            raise SessionServerError(f"session_url denied by scope gate: {decision.reason}")
        try:
            import httpx  # type: ignore[import-not-found]
        except ImportError as exc:  # pragma: no cover - optional dependency
            raise RuntimeError("httpx is required for live Harbor transport") from exc
        client = httpx.AsyncClient(follow_redirects=False)
        owns_client = True

    try:
        try:
            response = await client.request(
                "POST",
                url,
                headers=headers,
                json=dict(repaired),
                timeout=timeout,
            )
        except Exception as exc:  # noqa: BLE001 - transport boundary
            logger.warning(
                "chat completion request to %s failed: %s",
                _redact(url),
                type(exc).__name__,
            )
            raise SessionServerError("transport failure during chat completion") from exc

        if isinstance(response, Mapping):
            status, body = 200, dict(response)
        else:
            status = int(getattr(response, "status_code", 200))
            if hasattr(response, "json"):
                body = response.json()
            else:
                body = {"value": response}
        if not isinstance(body, Mapping):
            body = {"value": body}
        if not 200 <= status < 300:
            raise SessionServerError(f"HTTP {status} from {_redact(url)}")
    finally:
        if owns_client and hasattr(client, "aclose"):
            await client.aclose()

    # Sanitize the assistant message using the same host-side helper.
    def clean(value: Any) -> Any:
        if isinstance(value, str):
            return _sanitize_text(value)[0]
        if isinstance(value, list):
            return [clean(item) for item in value]
        if isinstance(value, MutableMapping):
            return {key: clean(item) for key, item in value.items()}
        return value

    message = clean(_extract_assistant_message(body))

    tool_results: list[dict[str, Any]] = []
    observations: list[str] = []
    for entry in _iter_tool_entries(body):
        raw = _entry_text(entry)
        # Strict non-silent tool errors: an entry carrying an exit_code or
        # stderr surfaces as error JSON instead of being dropped/skipped.
        exit_code_raw = entry.get("exit_code", entry.get("exitCode", 0))
        try:
            exit_code = int(exit_code_raw)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            exit_code = 1
        stderr_raw = entry.get("stderr") if isinstance(entry.get("stderr"), str) else ""
        if not raw and not exit_code and not stderr_raw:
            continue
        text, flags = _sanitize_text(raw)
        if exit_code or stderr_raw or not raw:
            clean_stderr, stderr_flags = _sanitize_text(stderr_raw)
            flags = tuple(flags) + tuple(stderr_flags)
            text = format_tool_output(
                text,
                exit_code=exit_code or (1 if stderr_raw else 0),
                stderr=clean_stderr,
            )
        target = _entry_target(entry)
        if target is None:
            decision = _allow("local tool result without external target")
        else:
            decision = scope_check(
                target,
                action=entry.get("action"),
                allow_hosts=allow_hosts,
            )
        loss_mask = decision.loss_mask
        if flags:
            # Any sanitizer finding means the observation is not clean enough
            # to contribute to the training loss.
            loss_mask = 0
        tool_results.append(
            {
                "text": text,
                "loss_mask": loss_mask,
                "allowed": decision.allowed,
                "reason": decision.reason,
            }
        )
        if loss_mask:
            observations.append(text)

    if observations:
        observation_text = "\n".join(observations)
    else:
        observation_text = message.get("content") if isinstance(message.get("content"), str) else ""
    if budget_mix is not None:
        observation = budget_mix.format_output(max(1, action_index), observation_text)
    else:
        observation = inject_action_budget(observation_text, action_index, total_actions)
    loss_mask = 0 if any(item["loss_mask"] == 0 for item in tool_results) else 1

    return {
        "assistant_message": message,
        "message": message,
        "observation": observation,
        "loss_mask": loss_mask,
        "tool_results": tool_results,
        "url": _redact(url),
    }


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Check a Harbor v2 session server.")
    parser.add_argument("--base-url", default=None)
    args = parser.parse_args(argv)
    config = SessionServerConfig()
    if args.base_url:
        object.__setattr__(config, "base_url", args.base_url)
    bridge = HarborSessionBridge(config)
    try:
        result = asyncio.run(bridge.health())
    except SessionServerError as exc:
        print(f"health check failed: {exc}")
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
