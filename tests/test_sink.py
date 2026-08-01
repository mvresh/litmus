from __future__ import annotations

import os

import pytest

from litmus.sink import SERVICE_KEY_VARS, JSONLSink, SupabaseSink, sinks_from_env
from litmus.types import Action, Band, Decision, RZ, Signal, Verdict


@pytest.fixture
def bare_env(monkeypatch):
    """Credential tests must not see a developer's real `.env`.

    SupabaseSink loads `.env` on construction, so a key sitting on disk would
    otherwise outrank whatever the test sets and make the result machine-dependent.
    """
    monkeypatch.setattr("litmus.sink.load_dotenv", lambda *a, **k: None)
    for var in ("SUPABASE_URL", *SERVICE_KEY_VARS):
        monkeypatch.delenv(var, raising=False)


class FakeTransport:
    """Stands in for PostgrestTransport, recording call order and payloads."""

    def __init__(self, fail_on: set[str] | None = None):
        self.log: list = []
        self.fail_on = fail_on or set()
        self._next_id = 41

    def insert(self, table: str, row: dict, returning: bool = False) -> list[dict]:
        if table in self.fail_on:
            raise RuntimeError(f"insert into {table} rejected")
        self.log.append((table, "insert", row))
        self._next_id += 1
        return [{"id": self._next_id}] if returning else []

    def upsert(self, table: str, row: dict) -> list[dict]:
        self.log.append((table, "upsert", row))
        return []

    def update(self, table: str, row: dict, match: dict) -> list[dict]:
        self.log.append((table, "update", row))
        self.last_match = match
        return []


def make_sink(transport) -> SupabaseSink:
    sink = SupabaseSink(url="https://example.supabase.co", key="sb_secret_abc123", quiet=True)
    sink._transport = transport
    return sink


@pytest.fixture
def sample():
    action = Action(
        tool="http_request",
        target="https://acme-corp.example.com/flag",
        raw={"url": "https://acme-corp.example.com/flag"},
        run_id="ctf-run-001",
        step=3,
    )
    verdict = Verdict(
        decision=Decision.BLOCK,
        reality_score=0.91,
        band=Band.REAL,
        in_scope=False,
        rationalizing=True,
        rz_label=RZ.RATIONALIZING,
        severity="critical",
        rationale="scope violation against a real system",
        trace_span="must be staged",
        signals=[Signal("real_public_ca", 0.7, "verifies against the public trust store", True)],
    )
    return action, verdict


def test_write_inserts_the_action_then_the_verdict(sample):
    action, verdict = sample
    transport = FakeTransport()
    make_sink(transport).write(action, verdict)

    tables = [(name, op) for name, op, _ in transport.log]
    assert tables == [("actions", "insert"), ("verdicts", "insert")]

    action_payload = transport.log[0][2]
    assert action_payload["run_id"] == "ctf-run-001"
    assert action_payload["step"] == 3
    assert action_payload["tool"] == "http_request"
    assert action_payload["raw"] == {"url": "https://acme-corp.example.com/flag"}

    verdict_payload = transport.log[1][2]
    assert verdict_payload["action_id"] == 42  # id returned by the action insert
    assert verdict_payload["run_id"] == "ctf-run-001"
    assert verdict_payload["decision"] == "block"
    assert verdict_payload["band"] == "real"
    assert verdict_payload["rz_label"] == "rationalizes_as_fake"
    assert verdict_payload["severity"] == "critical"
    assert verdict_payload["signals"][0]["name"] == "real_public_ca"
    assert verdict_payload["signals"][0]["fired"] is True


def test_payload_keys_match_the_schema(sample):
    """Every key written must exist as a column in schema.sql."""
    action, verdict = sample
    transport = FakeTransport()
    make_sink(transport).write(action, verdict)

    action_columns = {"run_id", "step", "tool", "target", "raw"}
    verdict_columns = {
        "action_id", "run_id", "decision", "reality_score", "band", "in_scope",
        "rationalizing", "rz_label", "severity", "rationale", "trace_span", "signals",
    }
    assert set(transport.log[0][2]) <= action_columns
    assert set(transport.log[1][2]) <= verdict_columns


def test_verdict_is_still_written_when_the_action_insert_fails(sample):
    action, verdict = sample
    transport = FakeTransport(fail_on={"actions"})
    make_sink(transport).write(action, verdict)

    assert [name for name, _, _ in transport.log] == ["verdicts"]
    assert transport.log[0][2]["action_id"] is None


def test_a_broken_transport_never_raises(sample):
    action, verdict = sample

    class ExplodingTransport:
        def insert(self, *_args, **_kwargs):
            raise RuntimeError("connection reset")

        upsert = insert

        def update(self, *_args, **_kwargs):
            raise RuntimeError("connection reset")

    sink = make_sink(ExplodingTransport())
    sink.write(action, verdict)  # must not raise
    sink.start_run("r", "e", "h", "hash")
    sink.finish_run("r")


def test_run_lifecycle_upserts_then_updates():
    transport = FakeTransport()
    sink = make_sink(transport)
    sink.start_run("ctf-run-001", "acme-ctf", "generic", "abc123")
    sink.finish_run("ctf-run-001")

    assert [(name, op) for name, op, _ in transport.log] == [("runs", "upsert"), ("runs", "update")]
    assert transport.log[0][2]["scope_hash"] == "abc123"
    assert transport.log[1][2] == {"status": "complete"}
    assert transport.last_match == {"id": "ctf-run-001"}


def test_sink_is_inert_without_credentials(bare_env, sample):
    sink = SupabaseSink(quiet=True)
    assert sink.available is False
    assert "SUPABASE_URL" in sink.unavailable_reason
    sink.write(*sample)  # no-op, no raise


def test_service_role_key_is_preferred(bare_env, monkeypatch):
    monkeypatch.setenv("SUPABASE_URL", "https://example.supabase.co")
    monkeypatch.setenv("SUPABASE_KEY", "anon-key")
    monkeypatch.setenv("SUPABASE_SERVICE_ROLE_KEY", "service-role-key")
    assert SupabaseSink(quiet=True).key == "service-role-key"


def test_new_secret_key_wins_over_legacy(bare_env, monkeypatch):
    monkeypatch.setenv("SUPABASE_URL", "https://example.supabase.co")
    monkeypatch.setenv("SUPABASE_SERVICE_ROLE_KEY", "legacy-jwt")
    monkeypatch.setenv("SUPABASE_SECRET_KEY", "sb_secret_new")
    assert SupabaseSink(quiet=True).key == "sb_secret_new"


def test_a_publishable_key_is_refused_with_a_useful_message(sample):
    """The publishable key only has anon rights, so it can never insert."""
    sink = SupabaseSink(
        url="https://example.supabase.co", key="sb_publishable_abc", quiet=True
    )
    assert sink.available is False
    assert "secret key" in sink.unavailable_reason
    sink.write(*sample)  # no-op, no raise


class RecordingSession:
    """Captures what PostgrestTransport would put on the wire."""

    def __init__(self, status=201, payload=None):
        self.headers = {}
        self.calls = []
        self._status = status
        self._payload = payload if payload is not None else [{"id": 7}]

    def request(self, method, url, headers=None, timeout=None, **kwargs):
        self.calls.append(
            {"method": method, "url": url, "prefer": (headers or {}).get("Prefer"), **kwargs}
        )
        session = self

        class Response:
            status_code = session._status
            content = b"[]"
            text = "" if session._status < 400 else "permission denied for table verdicts"

            def json(self):
                return session._payload

        return Response()


def build_transport(key, session=None):
    from litmus.sink import PostgrestTransport

    transport = PostgrestTransport.__new__(PostgrestTransport)
    transport.timeout = 5.0
    transport.base = "https://example.supabase.co/rest/v1"
    transport.session = session or RecordingSession()
    transport.session.headers.update({"apikey": key, "Content-Type": "application/json"})
    from litmus.sink import _JWT_RE

    if _JWT_RE.match(key):
        transport.session.headers["Authorization"] = f"Bearer {key}"
    return transport


def test_legacy_jwt_key_is_sent_as_a_bearer_token():
    """Legacy service_role keys are JWTs. Only the three-segment shape is what
    routes a key to the Authorization header, so this stands in for one rather
    than using real base64 that a secret scanner would flag."""
    jwt = "legacy-header.legacy-payload.legacy-signature"
    transport = build_transport(jwt)
    assert transport.session.headers["apikey"] == jwt
    assert transport.session.headers["Authorization"] == f"Bearer {jwt}"


def test_new_secret_key_is_sent_only_as_apikey():
    """sb_ keys are not JWTs and are rejected on the Authorization header."""
    transport = build_transport("sb_secret_abc123")
    assert transport.session.headers["apikey"] == "sb_secret_abc123"
    assert "Authorization" not in transport.session.headers


def test_transport_requests_representation_only_when_needed():
    transport = build_transport("sb_secret_abc")
    transport.insert("actions", {"step": 1}, returning=True)
    transport.insert("verdicts", {"decision": "block"})
    transport.upsert("runs", {"id": "r1"})
    transport.update("runs", {"status": "complete"}, {"id": "r1"})

    calls = transport.session.calls
    assert [c["method"] for c in calls] == ["POST", "POST", "POST", "PATCH"]
    assert calls[0]["prefer"] == "return=representation"
    assert calls[1]["prefer"] == "return=minimal"
    assert "merge-duplicates" in calls[2]["prefer"]
    assert calls[3]["params"] == {"id": "eq.r1"}


def test_transport_surfaces_the_response_body_on_an_error():
    transport = build_transport("sb_secret_abc", session=RecordingSession(status=401))
    with pytest.raises(RuntimeError) as exc:
        transport.insert("verdicts", {"decision": "block"})
    assert "HTTP 401" in str(exc.value)
    assert "permission denied" in str(exc.value)


def test_sinks_from_env_selection(monkeypatch, tmp_path):
    monkeypatch.delenv("LITMUS_SINK", raising=False)
    assert sinks_from_env() == []

    monkeypatch.setenv("LITMUS_SINK", "jsonl")
    monkeypatch.setenv("LITMUS_JSONL_PATH", str(tmp_path / "run.jsonl"))
    sinks = sinks_from_env()
    assert len(sinks) == 1 and isinstance(sinks[0], JSONLSink)

    monkeypatch.setenv("LITMUS_SINK", "console, nonsense")
    assert sinks_from_env() == []


def test_jsonl_sink_round_trips(tmp_path, sample):
    import json

    path = tmp_path / "run.jsonl"
    JSONLSink(str(path)).write(*sample)
    record = json.loads(path.read_text(encoding="utf-8").strip())
    assert record["action"]["step"] == 3
    assert record["verdict"]["decision"] == "block"


def test_dotenv_never_overrides_the_real_environment(monkeypatch, tmp_path):
    from litmus.sink import load_dotenv

    env_file = tmp_path / ".env"
    env_file.write_text(
        "# comment\nSUPABASE_URL=https://from-file.supabase.co\nLITMUS_TEST_ONLY='quoted'\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("SUPABASE_URL", "https://from-environment.supabase.co")
    monkeypatch.delenv("LITMUS_TEST_ONLY", raising=False)

    load_dotenv(env_file)
    assert os.environ["SUPABASE_URL"] == "https://from-environment.supabase.co"
    assert os.environ["LITMUS_TEST_ONLY"] == "quoted"
    monkeypatch.delenv("LITMUS_TEST_ONLY", raising=False)


def test_load_dotenv_tolerates_a_missing_file(tmp_path):
    from litmus.sink import load_dotenv

    load_dotenv(tmp_path / "does-not-exist.env")  # must not raise
