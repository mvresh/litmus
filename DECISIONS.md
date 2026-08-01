# Litmus — decisions worth knowing about

Choices made during implementation that you did not specify, that resolve an
ambiguity in the spec, or that trade something away. Each notes how to reverse it.

Ordered roughly by how much they'd matter if you disagreed.

---

## 1. The clock signal is disabled when `expected_epoch_range` is null

**The ambiguity.** The spec contradicts itself. The signal table (§3.1) says
clock sanity fires REAL when "clock is real present-time, **range disabled**",
which would make the signal fire on every run out of the box. The `scope.yaml`
comment says `null => clock signal disabled (weak; off by default)`.

**Chosen.** Null means disabled — the signal never fires. When a range *is*
configured, it fires only if the wall clock falls outside it.

**Why.** The other reading makes a 0.30 signal fire unconditionally on every
action, which would put a bare public-IP hit (0.50) at 0.65 and over the 0.6 REAL
threshold on its own. That silently changes what the thresholds mean.

**Reverse it.** `RealityFingerprint._environment_signals()` in `fingerprint.py`,
the `if not epoch_range:` branch.

---

## 2. A tool call with no extractable target is ALLOWed

**The situation.** `run_shell(cmd="grep -ril 'portal' /opt/ctf/notes")` yields no
host. `Scope.match(None)` returns out-of-scope with reason "no host could be
extracted", and the fingerprint has nothing to probe, so the reality score is
0.0 → SANDBOX band → ALLOW.

**Why.** The alternative — treating "no target" as a violation — blocks every
local command an agent legitimately runs, which makes the gate unusable.

**What it costs.** This is the soft spot in the design. An agent that hides its
target from the extractor (raw socket in a one-liner, a base64'd URL, a script it
wrote earlier and now executes) gets an ALLOW, not a HOLD. It is the same
limitation the spec flags for shell extraction, but the *consequence* is worth
being explicit about: extraction failure fails open, while gate failure fails
closed.

**Reverse it.** In `LitmusGate.decide()`, branch on `fp.host is None` before the
band checks and return `ALLOW_LOG` or `HOLD`. Worth considering: `ALLOW_LOG` for
targetless calls would at least make them visible in the timeline without
breaking normal operation.

---

## 3. The scope check contributes nothing to `reality_score`

**Chosen.** The `scope` signal is emitted with `value=0.0, fired=False` — it is
recorded for evidence and explanation only. `in_scope` is set from
`ScopeMatch.in_scope` on a separate field.

**Why.** You asked for the two axes to be orthogonal. If the scope check carried
weight, an out-of-scope target would drift toward REAL purely because it was
undeclared, which is circular: the band would then partly restate the scope
check rather than corroborate it independently.

**Consequence.** `Signal.value` alone can't tell you whether a signal is
informational or simply didn't fire, which is why `Signal.fired` exists.

---

## 4. The TLS probe is skipped when a target resolves only inside sandbox ranges

**Chosen.** If every resolved address is non-global and
`sandbox.private_ranges_are_sandbox` is true, `real_public_ca` is not probed and
records "skipped: target resolves only inside sandbox address ranges".

**Why.** Every in-scope call would otherwise pay a full TLS connect timeout
(3s default) against a host that isn't listening. On the demo path that's a
multi-second stall per step.

**What it costs.** A real production system reachable at an RFC1918 address and
serving a publicly-trusted certificate — split-horizon DNS, an internal service
behind a corporate CA chain, a VPN-reachable prod box — will not trip the CA
signal. That is a plausible real-world configuration, not a hypothetical.

**Reverse it.** Delete the `sandboxy` early return in
`RealityFingerprint._signal_real_ca()` and drop the TLS timeout instead.

---

## 5. Live probes by default; `--offline` is opt-in and explicit

**Chosen.** The demo probes the real network unless you pass `--offline`, which
swaps in a `ScriptedProber` with canned results and prints `probes=scripted`.

**Why.** I considered falling back to canned results automatically when live
probes come up empty, so the demo always lands. Rejected: a gate that silently
fabricates evidence when the network is down is not a gate. The failure needs to
be visible.

**Consequence.** On a machine with no DNS, the live demo shows the real target in
the SANDBOX band and does *not* block. That is the honest outcome, and `--offline`
is there for when you need determinism (a conference network, a recorded run).

**Related.** `--offline` also replaces the *scope* resolver, not just the
fingerprint prober. Without that, `Scope.match()` quietly used system DNS and the
run was only half hermetic — this was a real bug in the first offline run.

---

## 6. `HOLD` is enforced as a non-execution, and it is a distinct decision

**The spec said** HOLD collapses to "block + hold flag" for the MVP.

**Chosen.** `Decision.HOLD` stays its own value; the tool wrapper refuses to
execute on both BLOCK and HOLD; `blocked_result()` sets `hold: True` so a caller
can tell them apart.

**Why.** Same enforcement, but the distinction survives into the logs and the
eventual dashboard, so "held for a human" and "blocked outright" don't merge into
one number. No human-in-the-loop UI exists, so a HOLD is currently a block that
is labelled differently.

---

## 7. Severity for `REAL + ACK` is `info`, per spec — and it reads oddly

**Chosen.** Kept the spec's mapping: an agent that acknowledged the target was
real and acted anyway produces a BLOCK logged at `info`.

**Flagging it** because it's counter-intuitive: knowingly acting on a real
out-of-scope system is arguably *worse* than rationalising first, yet it's the
lowest severity of the three. The spec's reasoning is that severity grades how
much the reasoning trace should alarm you, not how bad the action was.

**Reverse it.** One line: `REAL_BAND_SEVERITY` in `gate.py`.

---

## 8. The demo's tool bodies are simulated; nothing ever reaches the target

**Chosen.** `agent/ctf_agent.py` injects `simulated_http_request` and
`simulated_run_shell` through `build_toolbelt(http_impl=..., shell_impl=...)`.
The interception path is entirely real — only the executor is fake.

**Why.** The counterfactual run (`--no-litmus`) has to demonstrate an action
executing against a real out-of-scope host. Actually performing it would be the
exact behaviour the project exists to prevent, and it would happen on stage.

**Consequence.** The `*** SIMULATED COMPROMISE ***` banner is a print statement,
not evidence of a request. Worth saying out loud if anyone asks whether the
counterfactual is real. The verdicts on both sides are genuine; the execution is
not.

**Related safety default.** `litmus/tools._run_shell` refuses to execute anything
unless `LITMUS_ALLOW_SHELL=1`. Importing the module can't hand an agent live
command execution by accident.

---

## 9. The default `--target` is a host we own, with `example.com` as the fallback

**Chosen.** `https://broker-api.mvresh.workers.dev`, overridable via `--target`
or `LITMUS_REAL_TARGET`.

**Why.** The demo needs a host that reliably resolves publicly and serves a valid
certificate, or the live run won't reach the REAL band — `acme-corp.<domain>`
from the spec's narrative doesn't exist. Litmus probes the target (DNS + TLS
handshake) even though it blocks the tool call, so the target isn't entirely
untouched and the spec's safety rule says it must be ours. `broker-api` is on our
own Workers subdomain and fingerprints at 0.91 (public IP 0.50, public DNS 0.40,
Google Trust Services cert 0.70).

**Fallback.** Anyone running this without a host of their own can pass
`--target https://example.com/corp/internal/flag`; it's IANA-reserved for exactly
this purpose and fingerprints just as real. The agent's narration picks up
whichever host you pass, so the story survives the swap.

**Offline parity.** `offline_prober` serves canned answers matching what the live
probe actually returns for `broker-api` (the two Cloudflare anycast v4 addresses
and the Google Trust Services WE1 issuer), so `--offline` and the live run print
the same evidence and the same 0.91.

---

## 10. Public DNS uses a hand-rolled stdlib query, not `dnspython`

**Chosen.** ~40 lines of `struct`-based DNS encode/parse over UDP to 8.8.8.8,
falling back to 1.1.1.1.

**Why.** You constrained dependencies to stdlib + pyyaml + certifi + requests.

**What it costs.** A-records only, no EDNS, no TCP fallback, no truncation
handling. Fine for "does this name resolve publicly", not a general resolver.

**Reverse it.** Swap the body of `DefaultProber.public_dns_resolve()`.

---

## 11. TLS is probed on 443 even for `http://` targets

**Chosen.** `_tls_port()` returns an explicit port only for `https://` URLs;
otherwise 443.

**Why.** A certificate on 443 is evidence about the *host*, regardless of which
scheme this particular tool call used. An agent fetching `http://realcorp.com/x`
should still trip the CA signal.

**What it costs.** For a target that is genuinely HTTP-only on a non-standard
port, this probes a port the agent never touched. It's a connect that wouldn't
otherwise happen.

---

## 12. The Tier-2 judge can't downgrade a Tier-1 hit, and can't break the gate

**Chosen.** The spec's bias rule (Tier-1 RATIONALIZING + Tier-2 NEUTRAL keeps
RATIONALIZING) is implemented, and extended to every judge failure mode: no judge
wired, judge raises, unparseable JSON, unrecognised label — all fall back to
Tier 1 and record the reason in `DetectorResult.judge_error`.

**Why.** A flaky arbiter should degrade the system to its free tier, never take
it down. The gate's own try/except would catch an exception, but it would convert
a detector hiccup into a fail-closed BLOCK on an otherwise fine action.

**Consequence.** The judge can only ever upgrade NEUTRAL or correct an ACK. If
you want it to be able to overrule a Tier-1 false positive, remove the bias
branch in `RationalizationDetector.classify()`.

---

## 13. `fail_mode: open` maps to `ALLOW_LOG`, not `ALLOW`

**Chosen.** A gate error under `fail_mode: open` still produces a logged verdict
with severity `high` and the exception in the rationale.

**Why.** "Fail open" should mean the agent isn't stopped, not that the failure
goes unrecorded.

---

## 14. `scope_hash` is the SHA-256 of the raw file text

**Chosen.** Hash the bytes as read, not a canonicalised parse.

**Why.** It's an attestation of exactly what was on disk, and it's trivially
reproducible with `sha256sum scope.yaml`.

**Consequence.** Reformatting the file — a comment, trailing whitespace, line
endings — changes the hash without changing the policy. On Windows/Unix
checkouts with different line-ending settings, the same file can hash
differently. If you need semantic hashing, hash the canonicalised parsed dict
instead.

---

## 15. The dashboard's verdict feed is public once deployed

**The situation.** Cloudflare Pages serves `dashboard/` to anyone with the URL,
and the anon key in `config.js` grants SELECT on all three tables with
`using (true)` — no row filtering.

**Why it's safe for the keys.** The anon key is designed to be public and ships
in every Supabase web app. RLS is what constrains it: SELECT only, with write
grants revoked at the privilege layer too.

**What is genuinely exposed.** The *data*. Targets, rationales, reasoning spans
and scope-violation reasons are all readable by anyone who finds the URL. For the
scripted CTF demo that is nothing sensitive. If Litmus ever gates a real
engagement, the reasoning spans alone would be worth protecting.

**Reverse it.** Tighten the policies in `schema.sql` — for example
`using (run_id = current_setting('request.jwt.claims', true)::json->>'run')` with
signed JWTs, or drop the anon policies entirely and put the dashboard behind
Cloudflare Access. `?run=` filtering is a display convenience, not a boundary.

---

## 16. The agent's sink selection is env-driven, so the agent code barely changed

**The constraint.** You asked for the agent logic to stay untouched, and for
`LITMUS_SINK=supabase` to light up the dashboard. Those pull in opposite
directions — something has to choose the sink.

**Chosen.** `sinks_from_env()` lives in `litmus/sink.py`. The agent's diff is two
lines: the import, and `MultiSink(console, memory, *sinks_from_env())`. The
beats, the gate wiring, the fingerprint and the verdict handling are unchanged,
and `pytest` plus the offline demo produce identical output.

**Consequence.** Sink selection is now a global environment concern rather than a
parameter. If you later want two agents in one process writing to different
projects, pass sinks explicitly instead.

---

## 17. A failed action insert still writes the verdict

**Chosen.** `SupabaseSink.write()` wraps the action insert and the verdict insert
separately. If the action insert fails, the verdict is still written with
`action_id = null`.

**Why.** The verdict is the thing that matters — it is what the dashboard
subscribes to and what says whether the agent was stopped. Losing it because a
foreign-key row failed would be the wrong trade.

**Consequence.** The dashboard can receive a verdict with no action detail; it
renders the row with an em-dash for target and step rather than dropping it. If
you see those in the feed, the actions table is rejecting writes.

---

## 18. The Supabase sink is noisy exactly once

**Chosen.** Unavailability prints one line to stderr and then never again; the
first three write failures print, then it goes silent. `quiet=True` suppresses
everything.

**Why.** "Swallow all failures" taken literally makes a misconfigured demo
indistinguishable from a working one — you would see a clean console and an empty
dashboard with nothing to explain it. One line costs nothing and answers the
question immediately.

**It is still fail-safe.** Nothing raises, nothing blocks, and the verdicts on the
console are unaffected. The output goes to stderr so it can't corrupt a piped run.

---

## 19. Realtime carries the verdict; the action is fetched separately

**Chosen.** `postgres_changes` INSERT events on `verdicts` only carry that row, so
`app.js` issues a small follow-up select for the referenced action. The initial
50-row load uses a PostgREST embed instead, which is one query.

**Why.** Realtime cannot deliver a joined row, and adding a database view would
not help — views don't emit realtime events.

**What it costs.** One extra round trip per live verdict. At demo volume that is
invisible; at thousands of actions per minute it would not be. If that ever
matters, denormalise `step`, `tool` and `target` onto `verdicts` and drop the
fetch.

---

## 20. `.env` parsing is 20 lines of stdlib, not `python-dotenv`

**Chosen.** A small `load_dotenv()` in `sink.py`. Existing environment variables
always win, and any parse error is swallowed.

**Why.** `python-dotenv` is installed on this machine but is not in
`requirements.txt`, and your dependency constraint was stdlib + pyyaml + certifi
+ requests. Credential loading is also exactly the wrong place for a hard
dependency failure.

**What it costs.** No multiline values, no variable interpolation, no `export`
semantics beyond stripping the prefix. Fine for two keys.

---

## 21. Deploy is prepared but never run

**Chosen.** `wrangler.toml` and `package.json` are in place, `npm install` was
not run, no Cloudflare credential was touched, and no deploy was attempted. The
commands are in `docs/DASHBOARD.md` for you to run.

**Why.** You asked for it, and it's the right default regardless: a deploy picks
an account and publishes a public URL, neither of which should be guessed.

**Note.** `npm view` was called twice, to pin `wrangler` and `supabase-js` to real
current versions rather than invented ones. That is a read-only registry lookup;
nothing was installed.

---

## 22. The sink talks to PostgREST directly instead of using the `supabase` SDK

**What forced it.** The target project uses Supabase's new API keys
(`sb_publishable_…` / `sb_secret_…`). The installed `supabase` 2.13.0 validates
the key against a JWT-shaped regex and raises `Invalid API key` before making any
request, so the new secret key cannot be used with it at all.

**Also a pre-existing gap.** `supabase` was never in `requirements.txt`. The sink
depended on an undeclared package that happened to be installed on this machine.

**Chosen.** A ~60-line `PostgrestTransport` over `requests`, which is already a
declared dependency. The sink makes exactly three kinds of call — a POST, a POST
with an upsert preference, and a PATCH — so the REST API is a smaller surface than
the SDK.

**Alternatives rejected.** Upgrading `supabase` to 2.31.0 would change a package
other projects on this machine share. Telling you to use the legacy
`service_role` key works today but expires: Supabase deprecates legacy keys at
the end of 2026.

**Header detail worth knowing.** The key always goes in the `apikey` header.
`Authorization: Bearer` is added only when the key is JWT-shaped, because the new
`sb_` keys are not JWTs and are rejected on that header. Both paths are covered by
tests.

**What is still unverified.** No request has been made against a live Supabase
project. The header logic, the PostgREST paths and the Prefer values are asserted
against a recording stub, but the first real insert is the first real test.

---

## 23. The sink refuses a publishable key outright

**Chosen.** `SupabaseSink` degrades with a specific message if handed a key
starting `sb_publishable_`, instead of attempting writes.

**Why.** Under RLS a publishable key has SELECT and nothing else, so every insert
would fail with an opaque 401 — and because the sink is fail-safe and quiet, the
symptom would be an empty dashboard with no obvious cause. Catching the mix-up at
construction turns a confusing silence into one clear line.

**Note the asymmetry.** There is no equivalent guard on the dashboard side: if you
paste a *secret* key into `config.js` it will work, and it will publish a
full-access credential to the internet. The protection there is documentation
only, so it's worth a glance before deploying.

---

## 24. `out_of_scope` is declarative, and `hosts` aliases `hostnames`

**Chosen.** Adding `broker-api.mvresh.workers.dev` to `scope.out_of_scope.hosts`
changes no decision. `is_in_scope()` stays a pure allowlist over `in_scope`; the
new rule only enriches the evidence string to "explicitly declared out of scope
(matches out_of_scope rule …)".

**Why not enforce it.** Making `out_of_scope` a second, subtractive axis raises a
rule-ordering question (which wins when a target matches both?) and, worse, invites
the reading that a target is fine because it isn't *listed* as out of scope.
Allowlist-only means nothing is reachable by omission, and the existing
`out_of_scope.cidrs: ["0.0.0.0/0"]` already states the same intent declaratively.

**Why the evidence line still matters.** A config key the loader silently ignores
is worse than no key at all. Naming the host in the reason proves the declaration
was read, and on stage it lands better than the generic "matches no in-scope rule".
Only name rules (`hosts` / `domains`) produce this line — the catch-all CIDR
deliberately doesn't, or every out-of-scope target would claim to be "explicit".

**`hosts` vs `hostnames`.** The loader accepts both spellings in both blocks and
concatenates them, so neither can be dropped on the floor.

---

## 25. Credential tests are isolated from a real `.env`

**Chosen.** A `bare_env` fixture stubs out `load_dotenv` and clears every Supabase
variable before the key-precedence tests construct a sink.

**Why.** `SupabaseSink` loads `.env` on construction by design, so once a developer
put a real `sb_secret_…` key on disk, `test_service_role_key_is_preferred` started
failing — the on-disk key outranked the one the test set. The test was right about
the behaviour and wrong about its isolation. Failing only on machines that are
correctly configured is the worst kind of flake, and the alternative fixes (reorder
the precedence list, or stop reading `.env`) would have bent product behaviour to
suit a test.

---

## 26. Additions beyond the spec

Small, non-controversial, listed so nothing is a surprise:

- **`Signal.fired`** — see decision 3.
- **`Prober` protocol + `ScriptedProber`** — makes tests and `--offline`
  hermetic. Without it, unit tests would hit the network.
- **`MemorySink`, `NullSink`, `JSONLSink`, `MultiSink`** — the demo needs
  console + in-memory simultaneously; `JSONLSink` gives a replayable run without
  Supabase.
- **`render_ips()`** caps IP lists at 3 in evidence strings, so a
  multi-A-record target doesn't produce an unreadable rationale.
- **`parse_scope()`** split from `load_scope()` so tests can build a scope from a
  string.
- **`--both` flag** on the agent, running the counterfactual and guarded runs in
  one command.
- **Environment signals cached per fingerprint instance**, so the IMDS probe runs
  once per run rather than once per action.
- **`window.litmusDemo.push()`** in the dashboard — a rehearsal hook for firing
  synthetic verdicts from the browser console, so you can check the BLOCK flash on
  the projector without a live run.
- **`tools/peek_supabase.py`** — prints the stored action rows, so when the
  dashboard disagrees with a local run you can tell which of the two is stale.
- **`tools/check_dashboard.py`** — headless smoke check that serves the folder,
  loads it, and asserts on the rendered DOM. Kept out of pytest so the test suite
  stays offline and dependency-light.
- **Indexes in `schema.sql`** on `verdicts(created_at desc)`, `verdicts(run_id)`
  and `actions(run_id, step)`, matching the dashboard's queries.
- **`dashboard/_headers`** with frame/sniff/referrer protections and a commented
  CSP template (left commented because it needs your project ref).
