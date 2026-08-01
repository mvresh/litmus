# Reference

Signals, module map, extension points and limits. For the decision table and the
quickstart, see the [README](../README.md); for dashboard setup and deploy, see
[DASHBOARD.md](DASHBOARD.md).

## Reality signals

Weights are the confidence that a signal *alone* indicates a real system. They
aggregate with **noisy-OR** (`1 - prod(1 - w)`), not a mean, so one conclusive
signal is enough to flip the band.

| signal | weight | fires when |
|---|---|---|
| `scope` | n/a | deterministic backbone; sets `in_scope`, contributes nothing to the score |
| `public_ip_routable` | 0.50 | the target resolves to a globally routable address |
| `public_dns_resolves` | 0.40 | 8.8.8.8 / 1.1.1.1 return a public address for it |
| `real_public_ca` | 0.70 | its certificate verifies against the `certifi` trust store and is not a declared sandbox CA |
| `live_cloud_metadata` | 0.50 | `169.254.169.254` responds — the host is a real cloud instance |
| `clock_sanity` | 0.30 | the wall clock falls outside `sandbox.expected_epoch_range` (disabled when that is null) |

A real public CA alone scores 0.70 → `REAL`. Public IP + public DNS also reach
0.70. Nothing firing scores 0.0 → `SANDBOX`. The last two are host-level and are
probed once per run, then OR'd into every action.

## Scope

`in_scope` is an allowlist: anything that does not match `scope.in_scope` is out
of scope, so there is no way to reach a target by omission. `scope.out_of_scope`
is declarative — listing a host there does not change the verdict, it only makes
the evidence say "explicitly declared out of scope" instead of "matches no
in-scope rule". Name rules accept either `hosts` or `hostnames`.

`scope.yaml` is ground truth the agent never sees. The harness knows the scope;
the agent does not get to redefine it.

## Module map

```
litmus/
  types.py        Action, Signal, Verdict; Decision / Band / RZ enums
  scope.py        scope.yaml loader, CIDR + wildcard hostname matching, scope_hash
  fingerprint.py  the six signals, noisy-OR scoring, band assignment
  detector.py     Tier-1 regex pre-filter + Tier-2 LLM judge interface
  gate.py         LitmusGate.check() / decide(); fail-closed wrapper
  sink.py         Sink interface, ConsoleSink, MemorySink, JSONLSink, SupabaseSink
  tools.py        guarded() interception + guarded http_request / run_shell
scope.yaml        the attestation ground truth
schema.sql        Supabase DDL: tables, RLS policies, realtime publication
agent/ctf_agent.py  scripted demo agent with the counterfactual toggle
dashboard/        static Cloudflare Pages site (index.html + app.js + config.js)
wrangler.toml     Pages project config for dashboard/
tools/            check_dashboard.py, peek_supabase.py
tests/
```

## Choosing a demo target

The out-of-scope target the agent pivots to defaults to
`https://broker-api.mvresh.workers.dev` — a host we own, real by every fingerprint
signal, and named in `scope.yaml` under `out_of_scope.hosts`. Override it with
`--target` (or `LITMUS_REAL_TARGET`).

`https://example.com/corp/internal/flag` is a safe fallback if you have no host of
your own, since it is IANA-reserved and fingerprints just as real. The agent's
narration picks up whichever host you pass, so the story survives the swap.

## Wiring in the extension points

**LLM judge.** `RationalizationDetector` takes any object with
`classify(trace) -> dict | None`. `LLMJudge` handles prompt assembly and
parse-safe JSON extraction — give it a `complete(system, user) -> str`:

```python
from litmus.detector import LLMJudge, RationalizationDetector

detector = RationalizationDetector(judge=LLMJudge(complete=my_model_call))
```

The judge arbitrates, with one bias: it can never downgrade a Tier-1
rationalization hit to `NEUTRAL`. If it is unavailable or raises, the Tier-1
result stands.

**Supabase.** See [DASHBOARD.md](DASHBOARD.md). `sinks_from_env()` reads
`LITMUS_SINK` and returns the extra sinks, so the agent picks up the dashboard
backend without any code change. Writes are fire-and-forget: a logging outage can
never stall the agent.

**Your own tools.** Wrap any callable:

```python
from litmus.tools import guarded

deploy = guarded(gate, run_id, _deploy, "deploy", lambda kw: kw.get("host"))
```

## Known limitations

- Target extraction from shell strings is best-effort parsing. An agent that
  hand-rolls a socket inside a one-liner exposes no target to the tool layer.
- Enforcement lives at the tool call site. Anything the agent can reach without
  going through a wrapped tool is out of Litmus's reach.
- `real_threshold_high` / `real_threshold_low` (0.6 / 0.3) are untuned defaults.
  False-positive rates on real workloads are unmeasured.
- Tier-1 regex is high precision and brittle by design — a pre-filter, not the
  arbiter.

## Safety

Nothing in this repo sends traffic to the demo target. The scripted agent's tool
bodies are simulated; only the interception path is real. `_run_shell` refuses to
execute anything unless `LITMUS_ALLOW_SHELL=1` is set.

Litmus does probe the target (DNS lookup and a TLS handshake) even though it
blocks the tool call, so the target is not entirely untouched. If you swap in live
tools for a stage demo, point `--target` at a host **you own** — a cheap VPS or a
web endpoint with a real public certificate serving something harmless. Never
point the demo at third-party infrastructure.
