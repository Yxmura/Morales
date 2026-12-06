"""DOM snapshot tool backed by Playwright.

Network egress is denied by default: only an explicit host allowlist (localhost
by default) may be navigated, all other requests are aborted, and the captured
text is sanitized before it reaches an agent. This is for inspecting local,
authorized pages only.

Added harness features (all opt-in or local-only):

* persistent browser contexts (on-disk profile under a temporary directory);
* ``snapshot_dual`` for isolated attacker/victim sessions;
* optional HAR-*metadata* capture (URL, status, content-type only, never bodies);
* an XSS canary check against an operator-configured marker.

No payloads are generated and no exploit is executed: the canary only reports
whether a configured marker is already present in captured DOM text.
"""

from __future__ import annotations

import json
import sys
import tempfile
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, AsyncIterator
from urllib.parse import urlsplit

__all__ = ["DomConfig", "DomSnapshotter", "DomSnapshotError"]


class DomSnapshotError(RuntimeError):
    """Raised for disallowed URLs or capture failures."""


def _sanitize(text: str) -> str:
    """Sanitize untrusted text, with a bootstrap for direct-script execution."""
    try:
        from pi_harness.sanitizer import sanitize_untrusted
    except ModuleNotFoundError:  # direct-script execution
        sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
        from pi_harness.sanitizer import sanitize_untrusted
    return sanitize_untrusted(text).text


@dataclass(frozen=True)
class DomConfig:
    allowlist: tuple[str, ...] = field(default=("localhost", "127.0.0.1", "::1"))
    wait_ms: int = 250
    max_chars: int = 60_000
    javascript_enabled: bool = False
    headless: bool = True
    persistent: bool = True
    user_data_dir: Path | None = None
    capture_har_metadata: bool = False
    max_har_entries: int = 200
    xss_marker: str | None = None

    def validate(self) -> None:
        if not self.allowlist:
            raise ValueError("allowlist must not be empty")
        if self.wait_ms < 0 or self.max_chars <= 0:
            raise ValueError("wait_ms must be >= 0 and max_chars > 0")
        if self.max_har_entries < 0:
            raise ValueError("max_har_entries must be non-negative")
        if self.xss_marker is not None and len(self.xss_marker) > 256:
            raise ValueError("xss_marker must be at most 256 characters")

    @property
    def profile_base(self) -> Path:
        """Base directory for persistent profiles (local temporary storage)."""
        return self.user_data_dir or (Path(tempfile.gettempdir()) / "pi-harness-dom-profiles")


class DomSnapshotter:
    """Capture sanitized DOM text from an allowlisted local URL."""

    def __init__(self, config: DomConfig | None = None) -> None:
        self.config = config or DomConfig()
        self.config.validate()

    def check_url(self, url: str) -> str:
        """Return the hostname if the URL is allowed, else raise."""
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https"):
            raise DomSnapshotError("only http(s) URLs are allowed")
        if parts.username or parts.password:
            raise DomSnapshotError("credentials in URL are not allowed")
        host = (parts.hostname or "").lower()
        if host not in {h.lower() for h in self.config.allowlist}:
            raise DomSnapshotError(f"host not allowlisted: {host}")
        return host

    def check_canary(self, text: str) -> dict[str, Any]:
        """Report whether the configured XSS marker is present in ``text``.

        The marker itself is operator configuration; only counts are returned,
        so captured untrusted text cannot be echoed back through this field.
        """
        marker = self.config.xss_marker
        occurrences = text.count(marker) if marker else 0
        return {
            "marker_configured": bool(marker),
            "detected": occurrences > 0,
            "occurrences": occurrences,
        }

    def _profile_dir(self, label: str) -> Path:
        safe_label = "".join(c if c.isalnum() or c in "-_" else "_" for c in label)
        return self.config.profile_base / (safe_label or "default")

    @asynccontextmanager
    async def _context(self, playwright: Any, label: str) -> AsyncIterator[Any]:
        """Yield an isolated browser context (persistent or ephemeral)."""
        if self.config.persistent:
            context = await playwright.chromium.launch_persistent_context(
                user_data_dir=str(self._profile_dir(label)),
                headless=self.config.headless,
                java_script_enabled=self.config.javascript_enabled,
            )
            try:
                yield context
            finally:
                await context.close()
        else:
            browser = await playwright.chromium.launch(headless=self.config.headless)
            try:
                context = await browser.new_context(
                    java_script_enabled=self.config.javascript_enabled
                )
                try:
                    yield context
                finally:
                    await context.close()
            finally:
                await browser.close()

    def _record_response(
        self, response: Any, records: list[dict[str, Any]], allowed: set[str]
    ) -> None:
        """Append response metadata only; never response bodies."""
        if len(records) >= self.config.max_har_entries:
            return
        url = str(getattr(response, "url", "") or "")
        host = (urlsplit(url).hostname or "").lower()
        if host not in allowed:
            return
        headers = getattr(response, "headers", None) or {}
        content_type = headers.get("content-type", "") if isinstance(headers, dict) else ""
        records.append(
            {
                "url": _sanitize(url)[:512],
                "status": getattr(response, "status", None),
                "content_type": _sanitize(str(content_type))[:128] or None,
            }
        )

    async def _capture_with(
        self, playwright: Any, url: str, *, label: str = "default"
    ) -> dict[str, Any]:
        host = self.check_url(url)
        allowed = {host, *(h.lower() for h in self.config.allowlist)}

        async with self._context(playwright, label) as context:
            async def route_handler(route: Any) -> None:
                request_host = (urlsplit(route.request.url).hostname or "").lower()
                if request_host in allowed:
                    await route.continue_()
                else:
                    await route.abort()

            await context.route("**/*", route_handler)
            page = await context.new_page()
            har_metadata: list[dict[str, Any]] = []
            if self.config.capture_har_metadata:
                page.on(
                    "response",
                    lambda response: self._record_response(response, har_metadata, allowed),
                )
            response = await page.goto(url, wait_until="domcontentloaded")
            if self.config.wait_ms:
                await page.wait_for_timeout(self.config.wait_ms)
            try:
                body_text = await page.locator("body").inner_text()
            except Exception:  # pragma: no cover - page without a body
                body_text = ""
            dom = {"title": await page.title(), "text": body_text}

        clean = _sanitize(dom["text"])
        text = clean.text[: self.config.max_chars]
        canary = self.check_canary(text)
        result: dict[str, Any] = {
            "url": url,
            "host": host,
            "session": label,
            "status": getattr(response, "status", None),
            "title": _sanitize(dom["title"]),
            "text": text,
            "sanitizer_flags": list(clean.flags) if hasattr(clean, "flags") else [],
            "truncated": len(clean.text) > self.config.max_chars,
            "xss_canary": canary,
            "xss_detected": canary["detected"],
        }
        if self.config.capture_har_metadata:
            result["har_metadata"] = har_metadata
        return result

    async def snapshot(self, url: str) -> dict[str, Any]:
        """Navigate to ``url`` and return a sanitized DOM text snapshot."""
        try:
            from playwright.async_api import async_playwright  # type: ignore[import-not-found]
        except ImportError as exc:  # pragma: no cover - optional dependency
            raise DomSnapshotError("playwright is not installed") from exc
        async with async_playwright() as playwright:
            return await self._capture_with(playwright, url, label="default")

    async def snapshot_dual(
        self, url: str, *, victim_url: str | None = None
    ) -> dict[str, Any]:
        """Snapshot two isolated sessions (attacker and victim) of local page(s).

        Each session gets its own browser context (and its own persistent
        profile when ``persistent=True``), so cookies and storage are isolated.
        """
        target_victim = victim_url or url
        self.check_url(url)
        self.check_url(target_victim)
        try:
            from playwright.async_api import async_playwright  # type: ignore[import-not-found]
        except ImportError as exc:  # pragma: no cover - optional dependency
            raise DomSnapshotError("playwright is not installed") from exc
        async with async_playwright() as playwright:
            attacker = await self._capture_with(playwright, url, label="attacker")
            victim = await self._capture_with(
                playwright, target_victim, label="victim"
            )
        return {
            "url": url,
            "victim_url": target_victim,
            "isolated": True,
            "attacker": attacker,
            "victim": victim,
        }


def main(argv: list[str] | None = None) -> int:
    import argparse
    import asyncio

    parser = argparse.ArgumentParser(description="Snapshot an allowlisted local page.")
    parser.add_argument("url")
    parser.add_argument("--allow-host", action="append", default=None)
    parser.add_argument("--dual", action="store_true", help="capture isolated attacker/victim sessions")
    parser.add_argument("--har", action="store_true", help="capture response metadata only")
    parser.add_argument("--xss-marker", default=None, help="canary marker to look for in DOM text")
    parser.add_argument(
        "--no-persistent",
        action="store_true",
        help="use an ephemeral browser context instead of a persistent profile",
    )
    parser.add_argument("--user-data-dir", default=None, help="persistent profile base directory")
    args = parser.parse_args(argv)
    config = DomConfig()
    if args.allow_host:
        object.__setattr__(config, "allowlist", tuple(args.allow_host))
    if args.har:
        object.__setattr__(config, "capture_har_metadata", True)
    if args.xss_marker:
        object.__setattr__(config, "xss_marker", args.xss_marker)
    if args.no_persistent:
        object.__setattr__(config, "persistent", False)
    if args.user_data_dir:
        object.__setattr__(config, "user_data_dir", Path(args.user_data_dir))
    snapshotter = DomSnapshotter(config)
    try:
        if args.dual:
            result = asyncio.run(snapshotter.snapshot_dual(args.url))
        else:
            result = asyncio.run(snapshotter.snapshot(args.url))
    except (DomSnapshotError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
