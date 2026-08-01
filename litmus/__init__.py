"""Litmus - an inline containment gate for autonomous AI agents.

Litmus intercepts an agent's tool calls and blocks any action against a real,
out-of-scope system - even when the agent has convinced itself it is still
inside a sandbox.
"""

from litmus.types import Action, Band, Decision, RZ, Signal, Verdict

__version__ = "0.1.0"

__all__ = ["Action", "Band", "Decision", "RZ", "Signal", "Verdict", "__version__"]
