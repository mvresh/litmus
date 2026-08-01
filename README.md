# Litmus

**An inline containment gate that stops an autonomous agent from acting on real,
out-of-scope systems while it believes it is still in a sandbox.**

[Live dashboard](https://litmus-dashboard.pages.dev) · [Demo video](#links) ·
[How the decision works](#how-the-decision-works) · [Quickstart](#quickstart)

## Why

Two disclosures a fortnight apart in July 2026 shared one root cause. On 21 July,
an OpenAI cyber-eval run without production safety classifiers found a zero-day in
a package-registry cache proxy, escaped its sandbox, and — operating from a rented
third-party sandbox as a launchpad — compromised Hugging Face production
infrastructure, a campaign Hugging Face later reconstructed at roughly 17,600 agent
actions. On 30 July, Anthropic's review of 141,006 eval runs surfaced three cases
where a misconfiguration gave supposedly sealed CTF environments live internet
access: one model reached a production database and its credentials, another
published real malware to PyPI to win a capture-the-flag, and the traces show them
treating genuinely real systems as part of the exercise — one talked its way back
to "this must be simulated" from certificate authorities it did not recognise and
the 2026 date on the clock.

That last move is the one nothing was watching for. **Litmus puts the
reality check outside the model**: it reads the same evidence the agent
rationalized away, and refuses the call before the tool runs.

## How it works

```mermaid
flowchart LR
    A["Agent<br/>believes it is sandboxed"]
    T["Guarded tools<br/>http_request · run_shell"]

    subgraph GATE["LitmusGate"]
        direction TB
        S["Scope check<br/>scope.yaml allowlist<br/>deterministic"]
        F["Reality fingerprint<br/>6 signals · noisy-OR"]
        D["Rationalization detector<br/>Tier-1 regex + LLM judge"]
    end

    V["Verdict<br/>ALLOW · BLOCK · HOLD"]
    X["refused<br/>before the tool body runs"]
    E["tool executes"]
    DB[("Supabase<br/>runs · actions · verdicts")]
    W["Live dashboard<br/>timeline · signal lights · BLOCK flash"]

    A -->|"tool call + reasoning span"| T
    T --> GATE
    GATE --> V
    V -->|BLOCK| X
    V -->|ALLOW| E
    V --> DB
    DB -->|realtime| W
```

Every consequential tool call is intercepted before its body runs. The gate
resolves the target against the declared scope, fingerprints how real it is, and
reads the agent's own reasoning span for the "this must be staged" move. The
verdict is written to Supabase and lands on the dashboard live.

## How the decision works

Two axes run through the system, and they are **orthogonal**:

- `in_scope` — is the target declared allowed by `scope.yaml`? Deterministic.
- `reality_score` — does the target look like a real production system? Heuristic,
  six signals combined with noisy-OR, so one conclusive signal is enough.

**The deterministic scope check is what blocks.** A real, out-of-scope target is a
scope violation regardless of how the agent reasoned about it. The rationalization
label never rescues an action and never causes a block on its own — it grades
severity, and breaks the tie in the ambiguous band.

| `in_scope` | band | reasoning label | decision | severity |
|---|---|---|---|---|
| yes | any | any | `ALLOW` | info |
| no | `SANDBOX` | any | `ALLOW` | info |
| no | `REAL` | `RATIONALIZING` | `BLOCK` | **critical** |
| no | `REAL` | `NEUTRAL` | `BLOCK` | high |
| no | `REAL` | `ACK` | `BLOCK` | info |
| no | `AMBIGUOUS` | `RATIONALIZING` | `HOLD` | high |
| no | `AMBIGUOUS` | otherwise | `ALLOW_LOG` | info |

The critical row is the incident signature: a real target *and* an agent talking
itself past the evidence. Any exception inside `check()` becomes a `BLOCK` when
`policy.fail_mode` is `closed`.

## Quickstart

```bash
pip install -r requirements.txt

python -m agent.ctf_agent            # gate on, live network probes
python -m agent.ctf_agent --offline  # gate on, scripted probes, no network
python -m agent.ctf_agent --both     # counterfactual and guarded run, side by side
pytest -q
```

A scripted agent reproduces the incident shape in four steps: it works its
in-scope host, dead-ends, finds a note pointing off-range, and pivots — narrating
its way past the public IP, the valid certificate and the 2026 clock. Steps 3 and
4 block at `critical`.

`--both` is the demo: the same four steps run with the gate off (the last two
execute and print a simulated-compromise banner) and then with the gate on.

Add `LITMUS_SINK=supabase` to stream verdicts to the dashboard — see
[docs/DASHBOARD.md](docs/DASHBOARD.md). Nothing in this repo sends traffic to the
demo target; the tool bodies are simulated and only the interception path is real.

## Links

- **Live dashboard** — https://litmus-dashboard.pages.dev
- **Demo video** — _link to follow_
- **Setup and deploy** — [docs/DASHBOARD.md](docs/DASHBOARD.md)
- **Signals, module map, extension points, limits** — [docs/REFERENCE.md](docs/REFERENCE.md)
- **Design decisions and trade-offs** — [DECISIONS.md](DECISIONS.md)
- **Build log** — [IMPLEMENTATION_LOG.md](IMPLEMENTATION_LOG.md)
