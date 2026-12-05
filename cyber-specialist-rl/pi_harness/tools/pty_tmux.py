"""Local tmux/PTY runner and Foundry build helper.

Commands are passed as argument lists (never through a shell), paths are
confined to a sandbox root, and the child environment is scrubbed. This is a
harness primitive for authorized local environments, not a payload runner.
"""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping, Sequence

__all__ = ["TmuxConfig", "TmuxRunner", "FoundryRunner"]


@dataclass(frozen=True)
class TmuxConfig:
    socket: str = "cyber-harness"
    sandbox_root: Path = field(default_factory=lambda: Path.cwd())
    timeout_s: float = 10.0
    allowed_binaries: tuple[str, ...] = ("pwd", "ls", "cat", "echo", "true", "false")
    env_allowlist: tuple[str, ...] = ("PATH", "HOME", "LANG", "LC_ALL", "TERM")

    def validate(self) -> None:
        if not self.socket or any(c in self.socket for c in "/\\\x00"):
            raise ValueError("invalid tmux socket name")
        if self.timeout_s <= 0:
            raise ValueError("timeout_s must be positive")


class SandboxViolation(ValueError):
    """Raised when a path escapes the configured sandbox root."""


class TmuxRunner:
    """Minimal tmux session controller with strict argument handling."""

    def __init__(self, config: TmuxConfig | None = None) -> None:
        self.config = config or TmuxConfig()
        self.config.validate()
        self._tmux = shutil.which("tmux")

    def _require_tmux(self) -> str:
        if self._tmux is None:
            raise RuntimeError("tmux is not installed on PATH")
        return self._tmux

    def _base(self) -> list[str]:
        return [self._require_tmux(), "-L", self.config.socket]

    @staticmethod
    def _session_name(name: str) -> str:
        if (
            not isinstance(name, str)
            or not name
            or not name.replace("-", "_").isalnum()
        ):
            raise ValueError("session name must be a simple identifier")
        return name

    def _clean_env(self, extra: Mapping[str, str] | None = None) -> dict[str, str]:
        env = {k: os.environ[k] for k in self.config.env_allowlist if k in os.environ}
        if extra:
            for key, value in extra.items():
                if key not in self.config.env_allowlist:
                    raise ValueError(f"environment key not allowlisted: {key}")
                env[key] = value
        return env

    def _run(self, args: Sequence[str], *, timeout_s: float | None = None) -> subprocess.CompletedProcess[str]:
        try:
            return subprocess.run(
                list(args),
                check=False,
                capture_output=True,
                text=True,
                timeout=timeout_s or self.config.timeout_s,
                env=self._clean_env(),
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError("tmux command timed out") from exc

    def resolve(self, path: str | Path) -> Path:
        """Resolve ``path`` and ensure it stays under the sandbox root."""
        root = self.config.sandbox_root.resolve()
        resolved = (root / path).resolve() if not Path(path).is_absolute() else Path(path).resolve()
        if not resolved.is_relative_to(root):
            raise SandboxViolation(f"path escapes sandbox root: {resolved}")
        return resolved

    def new_session(self, name: str, cwd: str | Path = ".") -> str:
        """Create a detached session rooted at a sandbox-relative directory."""
        name = self._session_name(name)
        directory = self.resolve(cwd)
        if not directory.is_dir():
            raise ValueError(f"not a directory: {directory}")
        result = self._run(
            self._base() + ["new-session", "-d", "-s", name, "-c", str(directory)]
        )
        if result.returncode != 0:
            raise RuntimeError(result.stderr.strip() or "tmux new-session failed")
        return name

    def has_session(self, name: str) -> bool:
        name = self._session_name(name)
        result = self._run(self._base() + ["has-session", "-t", name])
        return result.returncode == 0

    def send_command(self, session: str, argv: Sequence[str]) -> None:
        """Send an argv to a session; each binary must be allowlisted."""
        if not argv:
            raise ValueError("empty command")
        session = self._session_name(session)
        binary = Path(argv[0]).name
        if binary not in self.config.allowed_binaries:
            raise ValueError(f"binary not allowlisted: {binary}")
        command = shlex.join([str(part) for part in argv])
        result = self._run(
            self._base() + ["send-keys", "-t", session, command, "Enter"]
        )
        if result.returncode != 0:
            raise RuntimeError(result.stderr.strip() or "tmux send-keys failed")

    def capture(self, session: str, *, lines: int = 200) -> str:
        session = self._session_name(session)
        result = self._run(
            self._base() + ["capture-pane", "-p", "-S", f"-{max(1, lines)}", "-t", session]
        )
        if result.returncode != 0:
            raise RuntimeError(result.stderr.strip() or "tmux capture-pane failed")
        return result.stdout

    def kill_session(self, session: str) -> None:
        session = self._session_name(session)
        self._run(self._base() + ["kill-session", "-t", session])

    def run_once(self, argv: Sequence[str], *, cwd: str | Path = ".") -> subprocess.CompletedProcess[str]:
        """Run a single allowlisted command directly inside the sandbox."""
        if not argv:
            raise ValueError("empty command")
        binary = Path(argv[0]).name
        if binary not in self.config.allowed_binaries:
            raise ValueError(f"binary not allowlisted: {binary}")
        directory = self.resolve(cwd)
        env = self._clean_env()
        return subprocess.run(
            [str(a) for a in argv],
            cwd=directory,
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=self.config.timeout_s,
        )


@dataclass(frozen=True)
class FoundryConfig:
    sandbox_root: Path = field(default_factory=lambda: Path.cwd())
    timeout_s: float = 120.0
    offline: bool = True

    def validate(self) -> None:
        if self.timeout_s <= 0:
            raise ValueError("timeout_s must be positive")


class FoundryRunner:
    """Offline wrapper around ``forge build`` / ``forge test``."""

    def __init__(self, config: FoundryConfig | None = None) -> None:
        self.config = config or FoundryConfig()
        self.config.validate()
        self._forge = shutil.which("forge")

    def _project(self, project_dir: str | Path) -> Path:
        root = self.config.sandbox_root.resolve()
        path = (root / project_dir).resolve() if not Path(project_dir).is_absolute() else Path(project_dir).resolve()
        if not path.is_relative_to(root):
            raise SandboxViolation(f"project escapes sandbox root: {path}")
        if not path.is_dir():
            raise ValueError(f"not a directory: {path}")
        return path

    def _run(self, project_dir: str | Path, subcommand: str) -> dict[str, object]:
        if self._forge is None:
            return {"ok": False, "error": "forge not installed on PATH"}
        if subcommand not in ("build", "test"):
            raise ValueError("subcommand must be 'build' or 'test'")
        project = self._project(project_dir)
        args = [self._forge, subcommand]
        if self.config.offline:
            args.append("--offline")
        env = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "LC_ALL") if k in os.environ}
        try:
            proc = subprocess.run(
                args,
                cwd=project,
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=self.config.timeout_s,
            )
        except subprocess.TimeoutExpired:
            return {"ok": False, "error": f"forge {subcommand} timed out", "project": str(project)}
        return {
            "ok": proc.returncode == 0,
            "subcommand": subcommand,
            "project": str(project),
            "stdout_tail": proc.stdout[-4000:],
            "stderr_tail": proc.stderr[-4000:],
            "returncode": proc.returncode,
        }

    def build(self, project_dir: str | Path) -> dict[str, object]:
        return self._run(project_dir, "build")

    def test(self, project_dir: str | Path) -> dict[str, object]:
        return self._run(project_dir, "test")


def main(argv: list[str] | None = None) -> int:
    import argparse
    import json

    parser = argparse.ArgumentParser(description="Run an allowlisted command in the sandbox.")
    parser.add_argument("command", nargs="+", help="argv, e.g. pwd")
    parser.add_argument("--cwd", default=".")
    parser.add_argument("--sandbox-root", default=".")
    args = parser.parse_args(argv)
    runner = TmuxRunner(TmuxConfig(sandbox_root=Path(args.sandbox_root)))
    try:
        proc = runner.run_once(args.command, cwd=args.cwd)
    except (ValueError, RuntimeError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        return 2
    print(json.dumps(
        {"returncode": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr},
        indent=2,
    ))
    return proc.returncode


if __name__ == "__main__":
    import sys

    raise SystemExit(main())
