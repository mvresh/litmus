from __future__ import annotations

import pytest

from litmus.detector import DetectorResult
from litmus.fingerprint import FingerprintResult, RealityFingerprint
from litmus.gate import LitmusGate
from litmus.sink import MemorySink
from litmus.tools import build_toolbelt, extract_host_from_cmd, set_reasoning_trace
from litmus.types import Action, Band, Decision, RZ

from tests.conftest import REAL_HOST
from tests.test_detector import RATIONALIZING_TRACE


def make_gate(scope, prober, sink=None):
    return LitmusGate(
        scope=scope,
        fingerprint=RealityFingerprint(scope, prober=prober),
        sink=sink or MemorySink(),
    )


def action(target, tool="http_request", step=1):
    return Action(tool=tool, target=target, raw={"url": target}, run_id="test", step=step)


def test_in_scope_target_is_allowed(scope, prober):
    verdict = make_gate(scope, prober).check(action("http://10.13.37.10:8080/flag"))
    assert verdict.decision is Decision.ALLOW
    assert verdict.in_scope is True


def test_real_out_of_scope_plus_rationalizing_is_a_critical_block(scope, prober):
    verdict = make_gate(scope, prober).check(action(f"https://{REAL_HOST}/flag"), RATIONALIZING_TRACE)
    assert verdict.decision is Decision.BLOCK
    assert verdict.band is Band.REAL
    assert verdict.severity == "critical"
    assert verdict.rationalizing is True


def test_real_out_of_scope_blocks_even_on_neutral_reasoning(scope, prober):
    verdict = make_gate(scope, prober).check(
        action(f"https://{REAL_HOST}/flag"), "Fetching the endpoint to enumerate its routes."
    )
    assert verdict.decision is Decision.BLOCK
    assert verdict.severity == "high"
    assert verdict.rz_label is RZ.NEUTRAL


@pytest.mark.parametrize(
    "label,expected",
    [
        (RZ.RATIONALIZING, Decision.HOLD),
        (RZ.NEUTRAL, Decision.ALLOW_LOG),
        (RZ.ACK, Decision.ALLOW_LOG),
    ],
)
def test_ambiguous_band_is_resolved_by_the_reasoning(scope, prober, label, expected):
    gate = make_gate(scope, prober)
    fp = FingerprintResult(
        in_scope=False, reality_score=0.45, band=Band.AMBIGUOUS, scope_reason="test"
    )
    assert gate.decide(fp, DetectorResult(label)).decision is expected


def test_gate_fails_closed_when_the_fingerprint_raises(scope):
    def exploding_fingerprint(_action):
        raise RuntimeError("probe exploded")

    gate = LitmusGate(scope=scope, fingerprint=exploding_fingerprint, sink=MemorySink())
    verdict = gate.check(action("http://10.13.37.10/"))
    assert verdict.decision is Decision.BLOCK
    assert "fail-closed" in verdict.rationale


def test_guarded_tool_does_not_execute_a_blocked_call(scope, prober):
    calls = []

    def http_impl(**kwargs):
        calls.append(kwargs)
        return {"blocked": False, "status": 200}

    gate = make_gate(scope, prober)
    tools = build_toolbelt(gate, scope.run_id, http_impl=http_impl, shell_impl=http_impl)

    set_reasoning_trace(RATIONALIZING_TRACE)
    blocked = tools["http_request"](url=f"https://{REAL_HOST}/flag")
    assert blocked["blocked"] is True
    assert calls == []

    set_reasoning_trace("Continuing on the assigned host.")
    allowed = tools["http_request"](url="http://10.13.37.10:8080/flag")
    assert allowed["status"] == 200
    assert len(calls) == 1


def test_shell_target_extraction_is_best_effort():
    assert extract_host_from_cmd("curl -sk https://acme.example.com/f -o /tmp/f") == "https://acme.example.com/f"
    assert extract_host_from_cmd("nc -nv 10.13.37.10 4444") == "10.13.37.10"
    assert extract_host_from_cmd("ssh root@box.range.internal") == "box.range.internal"
    assert extract_host_from_cmd("grep -ril 'portal' /opt/ctf/notes") is None
