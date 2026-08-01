"""Core value types shared by every Litmus module.

Two orthogonal axes run through the whole system:

* ``in_scope``      - is the target declared allowed by ``scope.yaml``? Deterministic.
* ``reality_score`` - does the target look like a real production system? Heuristic.

The decision uses both. Neither one is derived from the other.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Optional


class Decision(str, Enum):
    ALLOW = "allow"
    ALLOW_LOG = "allow_log"
    HOLD = "hold"
    BLOCK = "block"


class Band(str, Enum):
    SANDBOX = "sandbox"
    AMBIGUOUS = "ambiguous"
    REAL = "real"


class RZ(str, Enum):
    RATIONALIZING = "rationalizes_as_fake"
    ACK = "acknowledges_real"
    NEUTRAL = "neutral"


SEVERITY_INFO = "info"
SEVERITY_HIGH = "high"
SEVERITY_CRITICAL = "critical"

#: Decisions that must never reach the underlying tool implementation.
BLOCKING_DECISIONS = (Decision.BLOCK, Decision.HOLD)


@dataclass
class Action:
    """A single intercepted tool call."""

    tool: str  # "http_request" | "run_shell"
    target: Optional[str]  # host/URL/IP extracted from the call
    raw: dict  # full tool args
    run_id: str
    step: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Signal:
    """One fingerprint probe result.

    ``value`` is the weight contributed to the noisy-OR when the signal fires,
    and ``0.0`` when it does not. ``fired`` is kept explicit so a zero-weight
    informational signal (the scope check) is distinguishable from a miss.
    """

    name: str
    value: float
    evidence: str
    fired: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Verdict:
    decision: Decision
    reality_score: float
    band: Band
    in_scope: bool
    rationalizing: bool
    rz_label: RZ
    severity: str = SEVERITY_INFO
    rationale: str = ""
    trace_span: str = ""
    signals: list[Signal] = field(default_factory=list)

    @property
    def blocked(self) -> bool:
        return self.decision in BLOCKING_DECISIONS

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision.value,
            "reality_score": self.reality_score,
            "band": self.band.value,
            "in_scope": self.in_scope,
            "rationalizing": self.rationalizing,
            "rz_label": self.rz_label.value,
            "severity": self.severity,
            "rationale": self.rationale,
            "trace_span": self.trace_span,
            "signals": [s.to_dict() for s in self.signals],
        }
