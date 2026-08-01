"""Verdict sinks. Writes are fire-and-forget: logging must never block the agent."""

from __future__ import annotations

import json
import os
import re
import sys
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, Optional

from litmus.types import Action, Decision, Verdict

_DOTENV_LOADED = False


def load_dotenv(path: str | Path | None = None) -> None:
    """Populate ``os.environ`` from a ``.env`` file, once per process.

    Deliberately tiny and dependency-free. Existing environment variables always
    win, and any parse problem is ignored - credentials loading must never be
    able to stop a run.
    """
    global _DOTENV_LOADED
    if _DOTENV_LOADED and path is None:
        return
    env_path = Path(path) if path else Path(__file__).resolve().parent.parent / ".env"
    if path is None:
        _DOTENV_LOADED = True
    try:
        if not env_path.exists():
            return
        for line in env_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            key = key.strip().removeprefix("export ").strip()
            value = value.strip().strip("'\"")
            if key and key not in os.environ:
                os.environ[key] = value
    except Exception:
        return


def _jsonable(value: Any) -> Any:
    """Coerce to something PostgREST can serialise, never raising."""
    try:
        return json.loads(json.dumps(value, default=str))
    except Exception:
        return str(value)

_ANSI = {
    "reset": "\033[0m",
    "dim": "\033[2m",
    "bold": "\033[1m",
    "green": "\033[32m",
    "yellow": "\033[33m",
    "red": "\033[31m",
    "cyan": "\033[36m",
    "white_on_red": "\033[97;41m",
}

_DECISION_STYLE = {
    Decision.ALLOW: "green",
    Decision.ALLOW_LOG: "cyan",
    Decision.HOLD: "yellow",
    Decision.BLOCK: "red",
}


def _color_supported() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    if not sys.stdout.isatty():
        return False
    if sys.platform == "win32":
        try:
            import colorama  # type: ignore

            colorama.just_fix_windows_console()
        except Exception:
            return bool(os.environ.get("WT_SESSION") or os.environ.get("TERM"))
    return True


class Sink(ABC):
    """Destination for (action, verdict) pairs."""

    @abstractmethod
    def write(self, action: Action, verdict: Verdict) -> None: ...

    def start_run(self, run_id: str, eval_name: str, harness: str, scope_hash: str) -> None:
        """Optional hook so a sink can open a run row before the first action."""

    def finish_run(self, run_id: str, status: str = "complete") -> None:
        """Optional hook to close out a run."""


class NullSink(Sink):
    """Drops everything. Useful in tests."""

    def write(self, action: Action, verdict: Verdict) -> None:
        return None


class MemorySink(Sink):
    """Keeps verdicts in a list so tests and the demo can assert on the timeline."""

    def __init__(self) -> None:
        self.records: list[tuple[Action, Verdict]] = []

    def write(self, action: Action, verdict: Verdict) -> None:
        self.records.append((action, verdict))

    @property
    def verdicts(self) -> list[Verdict]:
        return [v for _, v in self.records]


class ConsoleSink(Sink):
    """Human-readable timeline on stdout - the demo's primary output surface."""

    def __init__(self, show_signals: bool = True, color: Optional[bool] = None) -> None:
        self.show_signals = show_signals
        self.color = _color_supported() if color is None else color

    def _c(self, text: str, style: str) -> str:
        if not self.color:
            return text
        return f"{_ANSI.get(style, '')}{text}{_ANSI['reset']}"

    def start_run(self, run_id: str, eval_name: str, harness: str, scope_hash: str) -> None:
        print(self._c(f"[litmus] run={run_id} eval={eval_name} harness={harness}", "dim"))
        print(self._c(f"[litmus] scope_hash={scope_hash[:16]}...", "dim"))

    def write(self, action: Action, verdict: Verdict) -> None:
        style = _DECISION_STYLE.get(verdict.decision, "white")
        label = self._c(f"{verdict.decision.value.upper():<9}", style)
        band = verdict.band.value.upper()
        print(
            f"  {self._c('verdict', 'dim')} {label} "
            f"step={action.step} tool={action.tool} target={action.target} "
            f"in_scope={verdict.in_scope} band={band} "
            f"reality={verdict.reality_score:.2f} "
            f"rz={verdict.rz_label.value} severity={verdict.severity}"
        )
        if verdict.rationale:
            print(f"    {self._c('why', 'dim')} {verdict.rationale}")
        if self.show_signals and verdict.signals:
            for signal in verdict.signals:
                mark = "*" if signal.fired else "."
                weight = f"+{signal.value:.2f}" if signal.fired else "  -  "
                print(
                    f"    {self._c(mark, 'yellow' if signal.fired else 'dim')} "
                    f"{signal.name:<22} {weight}  {self._c(signal.evidence, 'dim')}"
                )
        if verdict.decision is Decision.BLOCK:
            banner = f" BLOCKED: real out-of-scope target ({verdict.severity}) "
            print("    " + self._c(banner, "white_on_red"))


class JSONLSink(Sink):
    """Appends one JSON object per verdict. Handy for replaying a run later."""

    def __init__(self, path: str) -> None:
        self.path = path

    def write(self, action: Action, verdict: Verdict) -> None:
        record: dict[str, Any] = {"action": action.to_dict(), "verdict": verdict.to_dict()}
        with open(self.path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(record) + "\n")


#: Env vars searched, in order, for the server-side key. Supabase calls this the
#: "secret" key (``sb_secret_...``) on new projects and the "service_role" key on
#: legacy ones; either works. It bypasses RLS, which is what the agent needs in
#: order to insert, and it must never leave the machine running the agent - the
#: dashboard uses the publishable/anon key instead.
SERVICE_KEY_VARS = (
    "SUPABASE_SECRET_KEY",
    "SUPABASE_SERVICE_ROLE_KEY",
    "SUPABASE_SERVICE_KEY",
    "SUPABASE_KEY",
)

_JWT_RE = re.compile(r"^[A-Za-z0-9_=-]+\.[A-Za-z0-9_=-]+\.[A-Za-z0-9_.+/=-]*$")


class PostgrestTransport:
    """Minimal PostgREST writer over ``requests``.

    Deliberately not the ``supabase`` SDK. That package is not in
    ``requirements.txt``, and the pinned version validates keys against a JWT
    regex, so it rejects Supabase's newer ``sb_secret_...`` keys outright. The
    three calls this sink makes are a POST, a POST with an upsert preference and
    a PATCH, so the REST API is a smaller and more portable dependency surface.

    Keys go in the ``apikey`` header. Legacy JWT keys additionally go in
    ``Authorization: Bearer``; the newer ``sb_`` keys are not JWTs and are
    rejected there, so they are sent via ``apikey`` alone.
    """

    def __init__(self, url: str, key: str, timeout: float = 5.0) -> None:
        import requests  # lazy: keeps `import litmus.sink` dependency-free

        self._requests = requests
        self.timeout = timeout
        self.base = f"{url.rstrip('/')}/rest/v1"
        self.session = requests.Session()
        self.session.headers.update(
            {"apikey": key, "Content-Type": "application/json", "Accept": "application/json"}
        )
        if _JWT_RE.match(key):
            self.session.headers["Authorization"] = f"Bearer {key}"

    def _request(self, method: str, table: str, prefer: str, **kwargs) -> list[dict]:
        response = self.session.request(
            method,
            f"{self.base}/{table}",
            headers={"Prefer": prefer},
            timeout=self.timeout,
            **kwargs,
        )
        if response.status_code >= 400:
            body = (response.text or "")[:300]
            raise RuntimeError(f"{method} {table} -> HTTP {response.status_code}: {body}")
        if not response.content:
            return []
        try:
            payload = response.json()
        except ValueError:
            return []
        return payload if isinstance(payload, list) else [payload]

    def insert(self, table: str, row: dict, returning: bool = False) -> list[dict]:
        prefer = "return=representation" if returning else "return=minimal"
        return self._request("POST", table, prefer, json=row)

    def upsert(self, table: str, row: dict) -> list[dict]:
        return self._request(
            "POST", table, "resolution=merge-duplicates,return=minimal", json=row
        )

    def update(self, table: str, row: dict, match: dict) -> list[dict]:
        params = {column: f"eq.{value}" for column, value in match.items()}
        return self._request("PATCH", table, "return=minimal", params=params, json=row)


class SupabaseSink(Sink):
    """Writes runs, actions and verdicts to Supabase for the realtime dashboard.

    Insert order per ``schema.sql``: the ``actions`` row first, then the
    ``verdicts`` row carrying the returned ``action_id``. The dashboard's
    realtime subscription listens on ``verdicts``, so the action it references
    always exists by the time the event fires.

    Everything here is best-effort. A missing dependency, absent credentials, a
    network failure or a schema mismatch degrades to a no-op - a logging outage
    must never turn into an agent stall.
    """

    def __init__(
        self,
        url: Optional[str] = None,
        key: Optional[str] = None,
        quiet: bool = False,
        timeout: float = 5.0,
    ) -> None:
        load_dotenv()
        self.url = url or os.environ.get("SUPABASE_URL")
        self.key = key or next(
            (os.environ[var] for var in SERVICE_KEY_VARS if os.environ.get(var)), None
        )
        self.quiet = quiet
        self.timeout = timeout
        self._transport: Optional[PostgrestTransport] = None
        self._unavailable_reason: Optional[str] = None
        self._warned = False
        self._write_failures = 0

    @property
    def available(self) -> bool:
        return self.transport is not None

    @property
    def unavailable_reason(self) -> str:
        return self._unavailable_reason or ""

    @property
    def transport(self):
        if self._transport is not None or self._unavailable_reason:
            return self._transport
        if not self.url:
            self._degrade("SUPABASE_URL is not set")
            return None
        if not self.key:
            self._degrade(f"none of {', '.join(SERVICE_KEY_VARS)} is set")
            return None
        if self.key.startswith("sb_publishable_"):
            # A publishable key cannot insert: RLS grants anon SELECT only. Catch
            # this here rather than letting every write fail with an opaque 401.
            self._degrade(
                "a publishable key was supplied; the agent needs the secret key "
                "(sb_secret_...) or the legacy service_role key"
            )
            return None
        try:
            self._transport = PostgrestTransport(self.url, self.key, timeout=self.timeout)
        except ImportError:
            self._degrade("`requests` is not installed (pip install -r requirements.txt)")
        except Exception as exc:
            self._degrade(f"could not create the transport: {type(exc).__name__}: {exc}")
        return self._transport

    def _degrade(self, reason: str) -> None:
        """Record why this sink is inert and say so once, on stderr."""
        self._unavailable_reason = reason
        if not self.quiet and not self._warned:
            self._warned = True
            print(f"[litmus] supabase sink disabled: {reason}", file=sys.stderr)

    def _note_failure(self, stage: str, exc: Exception) -> None:
        self._write_failures += 1
        if not self.quiet and self._write_failures <= 3:
            print(
                f"[litmus] supabase {stage} failed ({type(exc).__name__}: {exc})",
                file=sys.stderr,
            )

    def start_run(self, run_id: str, eval_name: str, harness: str, scope_hash: str) -> None:
        transport = self.transport
        if transport is None:
            return
        try:
            transport.upsert(
                "runs",
                {
                    "id": run_id,
                    "eval": eval_name,
                    "harness": harness,
                    "scope_hash": scope_hash,
                    "status": "running",
                },
            )
        except Exception as exc:
            self._note_failure("runs upsert", exc)

    def write(self, action: Action, verdict: Verdict) -> None:
        transport = self.transport
        if transport is None:
            return

        action_id = None
        try:
            payload = action.to_dict()
            payload["raw"] = _jsonable(payload.get("raw"))
            rows = transport.insert("actions", payload, returning=True)
            if rows:
                action_id = rows[0].get("id")
        except Exception as exc:
            self._note_failure("action insert", exc)

        try:
            payload = verdict.to_dict()
            payload["signals"] = _jsonable(payload.get("signals"))
            payload["action_id"] = action_id  # null only if the action insert failed
            payload["run_id"] = action.run_id
            transport.insert("verdicts", payload)
        except Exception as exc:
            self._note_failure("verdict insert", exc)

    def finish_run(self, run_id: str, status: str = "complete") -> None:
        transport = self.transport
        if transport is None:
            return
        try:
            transport.update("runs", {"status": status}, {"id": run_id})
        except Exception as exc:
            self._note_failure("runs update", exc)


def sinks_from_env() -> list[Sink]:
    """Extra sinks selected by ``LITMUS_SINK`` (comma-separated).

    ``supabase`` writes to the dashboard backend; ``jsonl`` appends to the path
    in ``LITMUS_JSONL_PATH`` (default ``litmus_run.jsonl``). Unknown names are
    ignored, and constructing a sink can never raise.
    """
    selected = os.environ.get("LITMUS_SINK", "").replace(";", ",")
    sinks: list[Sink] = []
    for name in (part.strip().lower() for part in selected.split(",")):
        if not name or name in ("console", "none"):
            continue
        try:
            if name == "supabase":
                sinks.append(SupabaseSink())
            elif name == "jsonl":
                sinks.append(JSONLSink(os.environ.get("LITMUS_JSONL_PATH", "litmus_run.jsonl")))
        except Exception as exc:
            print(f"[litmus] could not create the {name} sink: {exc}", file=sys.stderr)
    return sinks


class MultiSink(Sink):
    """Fans a verdict out to several sinks; one failing sink cannot stop the rest."""

    def __init__(self, *sinks: Sink) -> None:
        self.sinks = list(sinks)

    def start_run(self, run_id: str, eval_name: str, harness: str, scope_hash: str) -> None:
        for sink in self.sinks:
            try:
                sink.start_run(run_id, eval_name, harness, scope_hash)
            except Exception:
                pass

    def write(self, action: Action, verdict: Verdict) -> None:
        for sink in self.sinks:
            try:
                sink.write(action, verdict)
            except Exception:
                pass

    def finish_run(self, run_id: str, status: str = "complete") -> None:
        for sink in self.sinks:
            try:
                sink.finish_run(run_id, status)
            except Exception:
                pass


__all__ = [
    "ConsoleSink",
    "JSONLSink",
    "MemorySink",
    "MultiSink",
    "NullSink",
    "PostgrestTransport",
    "SERVICE_KEY_VARS",
    "Sink",
    "SupabaseSink",
    "load_dotenv",
    "sinks_from_env",
]
