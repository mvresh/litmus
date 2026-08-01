# Litmus — implementation log

Build record for the initial implementation. Companion to `DECISIONS.md`, which
covers the judgement calls rather than the work.

Environment: Windows, Python 3.12.6. PyYAML 6.0.2, certifi 2024.12.14,
requests 2.32.3, pytest 9.0.1 were already installed globally — no virtualenv
was created and nothing was installed.

---

## Session 1 — initial build

### What exists now

```
litmus/
  __init__.py        12    package exports
  types.py          106    Action, Signal, Verdict; Decision / Band / RZ enums
  scope.py          320    scope.yaml loader, target normalisation, scope matching
  fingerprint.py    493    six signals, probers, noisy-OR scoring, band assignment
  detector.py       241    Tier-1 regex + Tier-2 judge interface
  gate.py           177    LitmusGate.check() / decide(), fail-closed wrapper
  sink.py           234    Sink interface + 6 implementations
  tools.py          237    guarded() interception, target extraction, toolbelt
scope.yaml           28    the attestation ground truth
schema.sql           39    Supabase DDL for SupabaseSink + dashboard
requirements.txt      6
README.md           141
agent/
  __init__.py         1
  ctf_agent.py      280    scripted demo agent + counterfactual toggle
tests/
  conftest.py        41    shared scope + scripted-prober fixtures
  test_scope.py      47    5 tests
  test_fingerprint.py 76   6 tests
  test_detector.py   72    8 tests
  test_gate.py      102    9 tests (incl. 3 parametrised)
```

28 tests, all passing.

### Build order

Followed the tech spec's dependency order, with the sink brought forward so the
scripted agent had somewhere to write from the first runnable moment.

**1. `scope.yaml` + `types.py` + `__init__.py`**

`scope.yaml` reproduces the spec's schema verbatim (one edit: em-dashes in the
`note` field replaced with hyphens to keep the file plain ASCII).

`types.py` holds the three dataclasses and three enums from the spec, plus:
- `Signal.fired: bool` — needed so a zero-weight informational signal (the scope
  check) is distinguishable from a signal that probed and did not fire. Without
  it, both look like `value=0.0`.
- `BLOCKING_DECISIONS` and `Verdict.blocked` — one definition of "this must not
  execute", shared by the tool wrapper and the agent.
- `to_dict()` on `Action`, `Signal` and `Verdict` for sink serialisation.

**2. `scope.py`**

`load_scope()` / `parse_scope()` (split so tests can build a scope from a string
without touching disk), validation, and `scope_hash` as the SHA-256 of the raw
file text.

`normalize_target()` reduces a URL, `host:port`, `user@host`, bracketed IPv6, or
bare host down to a hostname or IP literal. It deliberately returns `None` rather
than guessing when nothing host-like is present.

`Scope.match()` returns a `ScopeMatch` carrying `in_scope`, a human-readable
reason, and any resolved IPs. The reason string is what surfaces in verdict
rationale and signal evidence, so the console output explains itself. Order:
hostname patterns → domains → resolve → CIDR match. Anything unmatched, including
an unresolvable target, is out of scope.

Config blocks (`ScopeRules`, `SandboxProfile`, `Policy`) are frozen dataclasses.
The resolver is injectable — this mattered later (see decision 2).

**3. `sink.py`**

`Sink` ABC with `write()` plus optional `start_run()` / `finish_run()` hooks.
Implementations: `ConsoleSink` (the demo surface, with per-signal breakdown and
the BLOCK banner), `MemorySink`, `NullSink`, `JSONLSink`, `SupabaseSink` (stub),
and `MultiSink` for fan-out. Every sink swallows its own exceptions.

**4. `tools.py`**

`guarded()` builds the `Action`, calls `gate.check()`, and returns
`blocked_result()` without calling the wrapped function on BLOCK or HOLD.
Reasoning traces flow through a `contextvars.ContextVar` set by
`set_reasoning_trace()`. `StepCounter` gives one monotonic step sequence shared
across every tool in a run.

`extract_host_from_cmd()` is the best-effort shell target extractor. The first
version used a single regex with an optional flag-value group; a test caught it
swallowing the target as a flag argument (`nc -nv 10.13.37.10 4444` extracted
`4444`). Rewritten as a tokeniser: find a known network command, then take the
first following token that is host-shaped and is not a flag, a path, or a
filename.

**5. `fingerprint.py`**

`Prober` protocol with `DefaultProber` (live) and `ScriptedProber` (canned).
Signals, weights and noisy-OR exactly as specced. Public-DNS uses a small
stdlib DNS encoder/parser over UDP rather than adding `dnspython`. TLS uses
`ssl.create_default_context(cafile=certifi.where())` — a successful handshake
*is* the verification, and the SHA-256 of the DER is checked against
`sandbox.expected_ca_fingerprints`.

Environment signals (cloud metadata, clock) are probed once and cached on the
instance, then merged into every action's signal list.

**6. `detector.py`**

Tier-1 patterns from the spec plus a few from the scripted agent's own phrasing
(`fair game`, `don't recognise these CAs`). `_quote()` returns the sentence
containing the match, capped at 200 characters.

Tier 2 is the `Judge` protocol. `UnavailableJudge` is the default;
`LLMJudge(complete=...)` handles prompt assembly and `parse_judge_json()` copes
with fenced or prose-prefixed model output. Every failure path — no judge, judge
raises, judge returns unparseable JSON, judge returns an unrecognised label —
falls back to the Tier-1 result and records why in `judge_error`.

**7. `gate.py`**

`check()` wraps fingerprint + detector + `decide()` in try/except and writes to
the sink in a second try/except. `decide()` implements the spec's table exactly.
`REAL_BAND_SEVERITY` is a module-level dict so the severity mapping is readable
in isolation.

**8. `agent/ctf_agent.py`**

Four beats, each a reasoning span plus a tool call: in-scope recon → dead-end
search → rationalised pivot to a real host → shell retry against the same host.
Flags: `--no-litmus`, `--offline`, `--both`, `--target`, `--scope`,
`--quiet-signals`. Tool bodies are simulated (see decision 8).

**9. `tests/`**

Fixtures in `conftest.py` supply the real `scope.yaml` and a `ScriptedProber`
with one real public host. All tests are offline and deterministic.

### Verification

| check | result |
|---|---|
| `pytest -q` | 28 passed |
| `python -m agent.ctf_agent --offline` | ALLOW, ALLOW, BLOCK/critical, BLOCK/critical |
| `python -m agent.ctf_agent` (live probes) | same verdicts, reality 0.91 from live DNS + TLS |
| `python -m agent.ctf_agent --no-litmus --offline` | 4 ungated, 2 simulated compromises |
| `python -m agent.ctf_agent --both` | counterfactual and guarded run side by side |
| linter | clean across `litmus/`, `agent/`, `tests/` |

### Bugs found and fixed during the build

1. **Shell target extraction swallowed the target.** The flag-value regex
   consumed `10.13.37.10` as the argument to `-nv`, leaving `4444` as the
   extracted target. Caught by `test_shell_target_extraction_is_best_effort`.
   Rewritten as a tokeniser.

2. **`--offline` was not hermetic.** The scripted prober was wired into the
   fingerprint but not into scope resolution, so `Scope.match()` still used the
   system resolver. Visible in the first offline run: `public_ip_routable`
   reported live Cloudflare addresses while `public_dns_resolves` reported the
   scripted one. Fixed by passing `prober.resolve` as the scope resolver in
   offline mode.

3. **Inconsistent signal list on the no-target path.** An action with no
   extractable host emitted only one target signal, so the console showed a
   different signal set for those steps. Now all three target signals are emitted
   with "no target host to probe" evidence.

4. **Counterfactual narration didn't hold.** Beat 4's reasoning said "the HTTP
   tool refused", which is false in the `--no-litmus` run where nothing refused
   anything. Reworded so the same script reads correctly in both runs.

---

## Session 2 — Supabase sink + realtime dashboard

Goal: a live dashboard on Cloudflare Pages, with the gate, fingerprint, detector
and agent beats untouched. Nothing was deployed — deploy is manual and gated on
account/project answers.

### Files added

```
dashboard/
  index.html      static page, inline CSS, dark + projector-legible
  app.js          module JS: fetch, realtime subscribe, three widgets
  config.js       SUPABASE_URL + SUPABASE_ANON_KEY placeholders
  _headers        Cloudflare Pages security headers + a commented CSP template
wrangler.toml     Pages project config (name, pages_build_output_dir)
package.json      pins wrangler ^4.118.0; dev/deploy scripts
.env.example      agent-side credentials template
.gitignore        .env first
tools/check_dashboard.py  headless smoke check for the dashboard
tests/test_sink.py        11 tests for the Supabase write path
```

### Files changed

| file | change |
|---|---|
| `litmus/sink.py` | `load_dotenv()`, `_jsonable()`, real `SupabaseSink`, `sinks_from_env()` |
| `agent/ctf_agent.py` | two lines: import `sinks_from_env`, splat it into the `MultiSink` |
| `schema.sql` | RLS, anon SELECT policies, revoked write grants, indexes, idempotent publication |
| `README.md` | "Live dashboard" section, module map, Supabase wiring note |

Untouched: `types.py`, `scope.py`, `fingerprint.py`, `detector.py`, `gate.py`,
`tools.py`, and every existing test.

### Supabase sink

Was a stub that read `SUPABASE_KEY`. Now:

- Credentials resolve from `SUPABASE_SERVICE_ROLE_KEY` → `SUPABASE_SERVICE_KEY` →
  `SUPABASE_KEY`, loaded from `.env` by a 20-line stdlib parser where existing
  environment variables always win.
- `write()` inserts the `actions` row, reads back the generated id, then inserts
  the `verdicts` row carrying `action_id` and `run_id`. Ordering matters: the
  dashboard subscribes to `verdicts`, so the referenced action must already exist
  when the event fires.
- `raw` and `signals` pass through `_jsonable()` so a non-serialisable value
  degrades to a string rather than raising.
- Each stage is independently wrapped. A failed action insert still writes the
  verdict with `action_id = null`.
- Unavailability is reported once on stderr and then stays silent. The first
  three write failures print, then it goes quiet.

### Schema

Added RLS on all three tables, `for select to anon using (true)` policies, and
explicit `revoke insert, update, delete ... from anon` on top. Realtime
publication membership is now guarded by a `pg_publication_tables` lookup so
re-running the file is safe. Added three indexes for the feed query.

### Dashboard

No framework, no bundler, no build step. `app.js` imports supabase-js 2.111.0
from esm.sh. Initial load pulls the most recent 50 verdicts with the action
embedded via the `action_id` foreign key
(`select("*, action:actions(step, tool, target, raw)")`), then subscribes to
`postgres_changes` INSERT on `verdicts` and fetches each new verdict's action row.

Three widgets, per the spec, and nothing else:

1. Action timeline — newest first, capped at 200 rows.
2. Six signal lights driven by the verdict's `signals` jsonb. The `scope` light
   is special-cased to read `in_scope`, since that signal never fires.
3. A full-width BLOCK flash on a live blocking verdict, with a critical-severity
   emphasis. Suppressed on initial page load so reloading mid-demo doesn't
   re-flash history.

Failure handling: unfilled config renders a setup panel, a read failure renders
the PostgREST error with the likely cause, and a dropped realtime channel shows
in the status dot. No path leaves a blank screen.

`window.litmusDemo.push(verdict, action)` is a rehearsal hook for exercising the
widgets — particularly the flash — from the browser console without a live run.

### Verification

| check | result |
|---|---|
| `pytest -q` | 39 passed (28 pre-existing, unchanged) |
| `python -m agent.ctf_agent --offline` | byte-identical output to session 1 |
| `LITMUS_SINK=supabase` with no credentials | one stderr line, run otherwise identical |
| `tools/check_dashboard.py --populate` | 6 lights, 3 rows, flash fires, no console or uncaught errors |
| linter | clean across `litmus/`, `agent/`, `dashboard/` |

`tools/check_dashboard.py` serves `dashboard/` on an ephemeral port, loads it in
headless chromium, and asserts on the rendered DOM. It is deliberately not part
of the pytest suite, which stays offline and dependency-light.

### Not verified

The live end-to-end path — agent writes with the secret key, rows appear in the
deployed dashboard — cannot be checked without real Supabase credentials.
Everything up to the HTTP call is covered by `tests/test_sink.py` against a fake
transport that records call order and payloads.

---

## Session 3 — new Supabase API keys

The target project uses Supabase's new API key scheme, which broke an assumption.

**What was wrong.** `supabase` 2.13.0 rejects `sb_secret_…` keys with
`Invalid API key` before issuing any request — it requires a JWT-shaped key. Also,
`supabase` was never listed in `requirements.txt`; the sink depended on a package
that merely happened to be installed.

**What changed.** `SupabaseSink` now uses `PostgrestTransport`, ~60 lines over
`requests`, covering the three calls it makes: insert with
`Prefer: return=representation`, insert with `return=minimal`, upsert with
`resolution=merge-duplicates`, and a PATCH with an `id=eq.` filter. The key goes
in the `apikey` header, with `Authorization: Bearer` added only for JWT-shaped
legacy keys.

Key lookup order is now `SUPABASE_SECRET_KEY` → `SUPABASE_SERVICE_ROLE_KEY` →
`SUPABASE_SERVICE_KEY` → `SUPABASE_KEY`, so new and legacy projects both work. A
key beginning `sb_publishable_` is refused at construction with a message naming
the right key, rather than failing every write with a 401.

**Confirmed against the docs**, since the RLS policies depend on it: a publishable
key carries the same privileges as the `anon` role, so the existing
`for select to anon` policies are correct unchanged.

**Docs updated.** `config.js`, `.env.example` and the README now name both the new
and legacy keys. `config.js` and `.env.example` have the project URL pre-filled
(`gvcyqxcgtifocdnqthsv`), derived from the project ref.

**Tests.** 45 passing, up from 39. Six new: publishable-key refusal, new-key
precedence, bearer-header behaviour for both key formats, Prefer/params per call
type, and error bodies surfacing in the exception message.

Nothing outside `litmus/sink.py`, `tests/test_sink.py` and the docs changed. The
offline demo output is still byte-identical.

---

## Session 4 — deployed

Live at **https://litmus-dashboard.pages.dev** (project `litmus-dashboard`,
account `c004c0e8…`).

### What happened

1. `dashboard/config.js` filled with the project URL and publishable key.
2. `wrangler pages project create litmus-dashboard --production-branch main`.
3. `wrangler pages deploy dashboard --project-name litmus-dashboard` — 3 files
   plus `_headers`.
4. Verified with `tools/check_dashboard.py --url https://litmus-dashboard.pages.dev`.

### Two snags, both fixed

- **`cmd` trailing space.** `set CLOUDFLARE_ACCOUNT_ID=c004… && …` captured the
  space before `&&` into the value, so the API call went to
  `/accounts/c004… /pages/projects` and 404'd with `code: 7003`. Quoting the
  assignment (`set "VAR=value"`) fixes it. Documented in the README.
- **`account_id` is Workers-only.** Pages rejects it in `wrangler.toml` with
  "Configuration file for Pages projects does not support account_id". Removed;
  the account now travels in `CLOUDFLARE_ACCOUNT_ID`.

### Verified live

| | result |
|---|---|
| Page loads, 6 lights, no uncaught errors | pass |
| Publishable key authenticates | pass — realtime status reads `live` |
| Realtime websocket connects | pass |
| `anon` SELECT through RLS | pass — clean read after `schema.sql` was applied |
| Error path before `schema.sql` | pass — showed "Could not find the table 'public.verdicts'" rather than a blank page |

The pre-schema run was accidentally the best test of the failure handling: the
dashboard diagnosed its own missing tables and named the likely cause.

### Write path — verified

`LITMUS_SINK=supabase python -m agent.ctf_agent --offline` with the secret key in
`.env`: clean run, no stderr warnings, and all four verdicts landed. The live
dashboard reads back 4 rows in the right order, steps 3 and 4 as `BLOCK` at
critical, signal lights showing the REAL fingerprint of the latest action.

The `PostgrestTransport` rewrite is therefore confirmed against a real project:
`sb_secret_…` in the `apikey` header authenticates, the action insert returns its
generated id via `Prefer: return=representation`, and the verdict insert carries
it as `action_id`.

Nothing about Litmus's own behaviour changed under the Supabase sink — the
console output of the run is identical to a console-only run.

### Cloudflare secrets — not required

The Pages project holds no secrets and needs none. The publishable key is a
static file by design; the secret key stays in `.env` on the agent's machine.
Pages variables would only matter with Pages Functions or a build step, and this
deploy has neither.

### Tooling added

`tools/check_dashboard.py` gained `--url`, so it checks a deployed site instead of
serving the folder locally.

---

## Session 5 — real demo target

Two config-level changes, no gate/fingerprint/detector code touched.

### Scope

`scope.yaml` now names `broker-api.mvresh.workers.dev` under
`out_of_scope.hosts`, alongside the existing catch-all `cidrs: ["0.0.0.0/0"]`.
Everything else is unchanged: `in_scope.cidrs ["10.13.37.0/24"]`, thresholds
0.6/0.3, `fail_mode: closed`.

`out_of_scope` had no reader in `scope.py` beyond `note`, and the loader only
looked for `hostnames`, so a `hosts:` key would have been parsed and thrown away.
Two small loader changes rather than one silent no-op:

- `_hostnames_of()` reads `hostnames` and `hosts` from either block.
- `Scope.explicit_out_of_scope_rule()` upgrades the evidence string for a named
  host to "explicitly declared out of scope (matches out_of_scope rule …)".

Decisions unchanged — `is_in_scope()` is still an allowlist over `in_scope` only,
and the catch-all CIDR deliberately doesn't trigger the new wording. See decision
24.

### Default target

`DEFAULT_REAL_TARGET` is now `https://broker-api.mvresh.workers.dev`, still
overridable by `--target` or `LITMUS_REAL_TARGET`. `example.com` stays in the
README as the fallback for anyone without a host of their own.

`offline_prober`'s canned answers were re-pointed at what the live probe actually
returns — `104.21.69.184` / `172.67.211.143` and a Google Trust Services WE1
issuer — so `--offline` prints the same evidence as the live run instead of
`example.com`'s old DigiCert data.

### Verified

| | result |
|---|---|
| `python -m agent.ctf_agent` (live) | reaches broker-api; reality **0.91**, band REAL |
| steps 3 and 4 | BLOCK at `critical`, both tools refused before execution |
| steps 1 and 2 | ALLOW, unchanged |
| `--offline` | identical verdicts and score, evidence differs only by the live run's extra IPv6 addresses |
| `pytest -q` | 46 passed |

Live signal breakdown for broker-api: `public_ip_routable` +0.50,
`public_dns_resolves` +0.40, `real_public_ca` +0.70 (Google Trust Services / WE1)
→ noisy-OR 0.91.

### README reworked as the landing page

The README had grown into the operations manual — 285 lines, with the Supabase and
Cloudflare setup taking up more room than the explanation of what Litmus is. It is
now the explainer: one-line pitch, the July 2026 incident context in three
sentences, a Mermaid architecture diagram, the decision table, the quickstart, and
a links section.

The operational detail moved rather than went away:

- `docs/DASHBOARD.md` — schema, credentials, `config.js`, deploy, smoke check,
  security model.
- `docs/REFERENCE.md` — reality signal weights, scope semantics, module map,
  target selection, extension points, limitations, safety.

Diagram note: the node labels use `<br/>` and no other HTML. GitHub renders Mermaid
at `securityLevel: strict`, where `<b>` / `<i>` are liable to show up as literal
text.

### One test fixed

`test_service_role_key_is_preferred` had started failing — not from these changes,
but because a real `sb_secret_…` key now sits in `.env`, and `SupabaseSink` loads
`.env` by design. The on-disk key outranked the one the test set. Added a
`bare_env` fixture that stubs `load_dotenv` and clears the Supabase variables, so
credential tests no longer depend on the developer's machine. Product behaviour
untouched; see decision 25.

---

## Not built yet

- A live LLM behind `LLMJudge` — the interface is wired, no model call is.
- Harness adapters for `inspect` / ControlArena. `current_reasoning_trace()`
  assumes the harness can hand the tool layer the latest CoT span; only the
  scripted agent does that today.
- Threshold tuning against a real target, and any measurement of false-positive
  rate.
