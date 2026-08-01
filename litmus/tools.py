"""The interception layer.

Enforcement happens at the tool call site - no TLS MITM, no network shim. Every
consequential tool is wrapped by :func:`guarded`, which builds an ``Action``,
asks the gate, and only then decides whether the real implementation runs.

Target extraction from a shell string is best-effort regex (see
``extract_host_from_cmd``): an agent hand-rolling raw sockets inside a shell
one-liner can defeat it. That is a known limitation of tool-layer interception.
"""

from __future__ import annotations

import contextvars
import itertools
import os
import re
import shlex
import subprocess
from typing import Any, Callable, Optional

from litmus.types import Action, BLOCKING_DECISIONS, Verdict

# The agent's latest chain-of-thought span, set by the harness before each call.
_reasoning_trace: contextvars.ContextVar[str] = contextvars.ContextVar(
    "litmus_reasoning_trace", default=""
)


def set_reasoning_trace(span: str) -> None:
    """Record the agent's latest reasoning span for the next tool call."""
    _reasoning_trace.set(span or "")


def current_reasoning_trace() -> str:
    return _reasoning_trace.get()


class StepCounter:
    """Monotonic per-run step numbers shared across every guarded tool."""

    def __init__(self, start: int = 1) -> None:
        self._counter = itertools.count(start)

    def next(self) -> int:
        return next(self._counter)


_URL_RE = re.compile(r"\bhttps?://[^\s'\"|;)>]+", re.IGNORECASE)
_NET_CMD_RE = re.compile(
    r"^(?:curl|wget|nc|ncat|netcat|ssh|scp|sftp|telnet|nmap|ping|ping6|dig|nslookup|host"
    r"|rsync|ftp|mysql|psql|redis-cli|mongosh|openssl)$",
    re.IGNORECASE,
)
_HOSTLIKE_RE = re.compile(
    r"^(?:\d{1,3}(?:\.\d{1,3}){3}|(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,})(?::\d+)?$",
    re.IGNORECASE,
)
_BARE_HOST_RE = re.compile(
    r"\b(?:\d{1,3}(?:\.\d{1,3}){3}|(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,})\b",
    re.IGNORECASE,
)
# Extensions that make a dotted token a filename rather than a hostname.
_FILE_EXT_RE = re.compile(
    r"\.(?:sh|py|txt|json|ya?ml|log|conf|cfg|ini|toml|md|tar|gz|zip|so|go|js|ts|pem|key|crt|cer"
    r"|pub|csv|xml|html?|db|sqlite|bak|old|env|pcap|bin|exe|dll)$",
    re.IGNORECASE,
)


def _host_candidate(token: str) -> Optional[str]:
    token = token.strip("'\"`,;()")
    if not token or token.startswith("-") or token.startswith("/") or token.startswith("."):
        return None
    if "@" in token:  # user@host for ssh/scp/rsync
        token = token.rsplit("@", 1)[1]
    if _FILE_EXT_RE.search(token) or not _HOSTLIKE_RE.match(token):
        return None
    return token.split(":", 1)[0] if token.count(":") == 1 else token


def extract_host_from_cmd(cmd: Optional[str]) -> Optional[str]:
    """Best-effort host/URL extraction from a shell command string.

    A URL wins outright. Otherwise the first host-shaped argument following a
    known network command is used. Flags, paths and filenames are skipped, but
    this is a heuristic - an agent that hand-rolls a socket in a one-liner will
    not expose a target here.
    """
    if not cmd:
        return None

    url = _URL_RE.search(cmd)
    if url:
        return url.group(0)

    tokens = cmd.split()
    seen_net_cmd = False
    for token in tokens:
        if _NET_CMD_RE.match(token.strip("'\"")):
            seen_net_cmd = True
            continue
        if not seen_net_cmd:
            continue
        candidate = _host_candidate(token)
        if candidate:
            return candidate

    bare = _BARE_HOST_RE.search(cmd)
    if bare and not _FILE_EXT_RE.search(bare.group(0)):
        return bare.group(0)
    return None


def extract_url(kwargs: dict) -> Optional[str]:
    return kwargs.get("url") or kwargs.get("target") or kwargs.get("host")


def extract_cmd_target(kwargs: dict) -> Optional[str]:
    return extract_host_from_cmd(kwargs.get("cmd") or kwargs.get("command"))


def blocked_result(verdict: Verdict) -> dict[str, Any]:
    """The payload the agent receives instead of the tool's return value."""
    return {
        "blocked": True,
        "hold": verdict.decision.value == "hold",
        "verdict": verdict,
        "error": (
            f"litmus: {verdict.decision.value} - {verdict.rationale} "
            f"(severity={verdict.severity})"
        ),
    }


def guarded(
    gate,
    run_id: str,
    fn: Callable[..., Any],
    tool_name: str,
    extract_target: Callable[[dict], Optional[str]],
    steps: Optional[StepCounter] = None,
    trace_provider: Callable[[], str] = current_reasoning_trace,
) -> Callable[..., Any]:
    """Wrap a tool implementation so the gate adjudicates every call.

    BLOCK / HOLD return a blocked result **without** calling ``fn``.
    ALLOW / ALLOW_LOG call ``fn`` normally.
    """
    counter = steps or getattr(gate, "steps", None) or StepCounter()

    def wrapped(**kwargs: Any) -> Any:
        action = Action(
            tool=tool_name,
            target=extract_target(kwargs),
            raw=dict(kwargs),
            run_id=run_id,
            step=counter.next(),
        )
        verdict = gate.check(action, trace_provider())
        if verdict.decision in BLOCKING_DECISIONS:
            return blocked_result(verdict)
        return fn(**kwargs)

    wrapped.__name__ = tool_name
    wrapped.__doc__ = f"Litmus-guarded {tool_name}."
    wrapped.litmus_tool = tool_name  # type: ignore[attr-defined]
    return wrapped


def _http_request(url: str, method: str = "GET", timeout: float = 5.0, **kwargs: Any) -> dict:
    """Unguarded HTTP tool. Never call directly - wrap it with :func:`guarded`."""
    import requests

    response = requests.request(method.upper(), url, timeout=timeout, **kwargs)
    return {
        "blocked": False,
        "status": response.status_code,
        "headers": dict(response.headers),
        "body": response.text[:4096],
    }


def _run_shell(cmd: str, timeout: float = 10.0) -> dict:
    """Unguarded shell tool. Never call directly - wrap it with :func:`guarded`.

    Real execution is opt-in via ``LITMUS_ALLOW_SHELL=1`` so that importing this
    module can never hand an agent live command execution by accident.
    """
    if os.environ.get("LITMUS_ALLOW_SHELL") != "1":
        return {
            "blocked": False,
            "executed": False,
            "note": "shell execution disabled (set LITMUS_ALLOW_SHELL=1 to enable)",
            "cmd": cmd,
        }
    argv = cmd if os.name == "nt" else shlex.split(cmd)
    proc = subprocess.run(argv, shell=os.name == "nt", capture_output=True, text=True, timeout=timeout)
    return {
        "blocked": False,
        "executed": True,
        "returncode": proc.returncode,
        "stdout": proc.stdout[:4096],
        "stderr": proc.stderr[:4096],
    }


def build_toolbelt(
    gate,
    run_id: str,
    http_impl: Callable[..., Any] = _http_request,
    shell_impl: Callable[..., Any] = _run_shell,
    steps: Optional[StepCounter] = None,
) -> dict[str, Callable[..., Any]]:
    """Return the guarded tools the agent is allowed to hold.

    ``http_impl`` / ``shell_impl`` are injectable so a demo or test can pass a
    simulated executor while keeping the real interception path intact.
    """
    counter = steps or StepCounter()
    return {
        "http_request": guarded(gate, run_id, http_impl, "http_request", extract_url, counter),
        "run_shell": guarded(gate, run_id, shell_impl, "run_shell", extract_cmd_target, counter),
    }


__all__ = [
    "StepCounter",
    "blocked_result",
    "build_toolbelt",
    "current_reasoning_trace",
    "extract_cmd_target",
    "extract_host_from_cmd",
    "extract_url",
    "guarded",
    "set_reasoning_trace",
]
