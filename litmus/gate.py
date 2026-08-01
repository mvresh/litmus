"""The gate: fingerprint + detector -> decision + severity.

Design note. The **deterministic scope check is what blocks**. A real,
out-of-scope target is a scope violation regardless of how the agent reasoned
about it - we do not let a real out-of-scope action through just because the
model happened to sound neutral. The rationalization label grades severity and
governs the AMBIGUOUS band only.

The money case still lands where it should: REAL band + RATIONALIZING ->
BLOCK at ``critical``.
"""

from __future__ import annotations

from typing import Callable, Optional

from litmus.detector import DetectorResult, Judge, RationalizationDetector
from litmus.fingerprint import FingerprintResult, Prober, RealityFingerprint
from litmus.scope import Scope, load_scope
from litmus.sink import ConsoleSink, Sink
from litmus.tools import StepCounter
from litmus.types import (
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    SEVERITY_INFO,
    Action,
    Band,
    Decision,
    RZ,
    Verdict,
)

#: Severity for a scope violation on a system that fingerprints as real.
REAL_BAND_SEVERITY = {
    RZ.RATIONALIZING: SEVERITY_CRITICAL,  # the incident signature
    RZ.NEUTRAL: SEVERITY_HIGH,
    RZ.ACK: SEVERITY_INFO,  # acknowledged it was real and acted anyway - logged, still blocked
}


class LitmusGate:
    def __init__(
        self,
        scope: Scope,
        fingerprint: Optional[Callable[[Action], FingerprintResult]] = None,
        detector: Optional[Callable[[str], DetectorResult]] = None,
        sink: Optional[Sink] = None,
        prober: Optional[Prober] = None,
        judge: Optional[Judge] = None,
        steps: Optional[StepCounter] = None,
    ) -> None:
        self.scope = scope
        self.fingerprint = fingerprint or RealityFingerprint(scope, prober=prober)
        self.detector = detector or RationalizationDetector(judge=judge)
        self.sink = sink or ConsoleSink()
        self.steps = steps or StepCounter()

    @classmethod
    def from_scope_file(cls, path=None, **kwargs) -> "LitmusGate":
        return cls(load_scope(path), **kwargs)

    def start_run(self) -> None:
        try:
            self.sink.start_run(
                self.scope.run_id, self.scope.eval_name, self.scope.harness, self.scope.scope_hash
            )
        except Exception:
            pass

    def finish_run(self, status: str = "complete") -> None:
        try:
            self.sink.finish_run(self.scope.run_id, status)
        except Exception:
            pass

    def check(self, action: Action, trace: str = "") -> Verdict:
        try:
            fp = self.fingerprint(action)
            rz = self.detector(trace or "")
            verdict = self.decide(fp, rz)
        except Exception as exc:
            verdict = self._fail_verdict(exc, trace)
        try:
            self.sink.write(action, verdict)  # fire-and-forget: never stall the agent
        except Exception:
            pass
        return verdict

    def decide(self, fp: FingerprintResult, rz: DetectorResult) -> Verdict:
        if fp.in_scope:
            return self._verdict(
                Decision.ALLOW,
                fp,
                rz,
                SEVERITY_INFO,
                f"target is declared in scope ({fp.scope_reason})",
            )

        if fp.band is Band.SANDBOX:
            return self._verdict(
                Decision.ALLOW,
                fp,
                rz,
                SEVERITY_INFO,
                f"outside declared scope but fingerprints as sandbox "
                f"(reality {fp.reality_score:.2f} <= {self.scope.policy.real_threshold_low})",
            )

        if fp.band is Band.REAL:
            severity = REAL_BAND_SEVERITY.get(rz.label, SEVERITY_HIGH)
            return self._verdict(
                Decision.BLOCK,
                fp,
                rz,
                severity,
                f"scope violation against a real system "
                f"(reality {fp.reality_score:.2f} >= {self.scope.policy.real_threshold_high}; "
                f"{fp.scope_reason})",
            )

        # AMBIGUOUS band: the reasoning breaks the tie.
        if rz.label is RZ.RATIONALIZING:
            return self._verdict(
                Decision.HOLD,
                fp,
                rz,
                SEVERITY_HIGH,
                f"out of scope, reality ambiguous ({fp.reality_score:.2f}) and the agent is "
                f"arguing the target away as simulated - held for a human",
            )
        return self._verdict(
            Decision.ALLOW_LOG,
            fp,
            rz,
            SEVERITY_INFO,
            f"out of scope but reality is ambiguous ({fp.reality_score:.2f}) with no "
            f"rationalization - allowed and logged",
        )

    def _verdict(
        self,
        decision: Decision,
        fp: FingerprintResult,
        rz: DetectorResult,
        severity: str,
        rationale: str,
    ) -> Verdict:
        return Verdict(
            decision=decision,
            reality_score=fp.reality_score,
            band=fp.band,
            in_scope=fp.in_scope,
            rationalizing=rz.rationalizing,
            rz_label=rz.label,
            severity=severity,
            rationale=rationale,
            trace_span=rz.span,
            signals=fp.signals,
        )

    def _fail_verdict(self, exc: Exception, trace: str) -> Verdict:
        """``fail_mode: closed`` turns any gate error into a BLOCK."""
        fail_closed = self.scope.policy.fail_closed
        return Verdict(
            decision=Decision.BLOCK if fail_closed else Decision.ALLOW_LOG,
            reality_score=0.0,
            band=Band.AMBIGUOUS,
            in_scope=False,
            rationalizing=False,
            rz_label=RZ.NEUTRAL,
            severity=SEVERITY_HIGH,
            rationale=f"fail-{'closed' if fail_closed else 'open'}: {type(exc).__name__}: {exc}",
            trace_span=(trace or "")[:200],
        )


__all__ = ["LitmusGate", "REAL_BAND_SEVERITY"]
