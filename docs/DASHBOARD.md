# Live dashboard — setup, deploy, security

**Currently deployed: https://litmus-dashboard.pages.dev**

A static realtime feed of verdicts on Cloudflare Pages. No framework, no build
step — `dashboard/` is served exactly as it sits on disk.

Three widgets: the action timeline, per-signal lights driven by the verdict's
`signals` jsonb, and a full-width BLOCK flash when a blocking verdict lands.

## 1. Create the tables

Paste `schema.sql` into the Supabase SQL editor (Dashboard → SQL Editor → New
query → Run). It is idempotent. It creates the three tables, enables Row Level
Security, grants the `anon` role SELECT and nothing else, and adds all three
tables to the `supabase_realtime` publication.

## 2. Give the agent write credentials

```bash
cp .env.example .env
```

Fill in `SUPABASE_URL` and the **secret** key from Supabase → Project Settings →
API Keys → Secret keys (`sb_secret_…`). On older projects that key is called
`service_role` and lives on the "Legacy anon, service_role API keys" tab; set
`SUPABASE_SERVICE_ROLE_KEY` instead. The sink accepts either format. `.env` is
gitignored and is only ever read by the agent.

```bash
LITMUS_SINK=supabase python -m agent.ctf_agent
```

Without `LITMUS_SINK`, runs are console-only. If the credentials are missing or
wrong, the sink prints one line to stderr and the run continues — logging can
never stall the agent.

> On Windows `cmd`, `set "LITMUS_SINK=supabase" && …` inside an already-quoted
> command loses the variable, and `set LITMUS_SINK=supabase && …` captures the
> space before `&&` into the value. Use `set LITMUS_SINK=supabase&& …`. A run
> that silently wrote nowhere looks identical on screen to one that logged.

The sink talks to PostgREST over `requests` rather than through the `supabase`
SDK. That keeps the dependency list to what is already in `requirements.txt`, and
it avoids the SDK's JWT-shaped key validation, which rejects the newer
`sb_secret_…` keys outright.

## 3. Point the dashboard at the same project

Edit `dashboard/config.js` and fill in `SUPABASE_URL` and the **publishable** key
(`sb_publishable_…`, or the legacy `anon` key). Optionally set `RUN_ID` to pin the
page to a single run (or use `?run=ctf-run-001` in the URL).

Pasting a secret key here would be a serious mistake, so the sink refuses to
start if it is handed a publishable key and the dashboard is documented to take
only the publishable one.

Preview it locally:

```bash
npx wrangler pages dev dashboard
```

## 4. Deploy

```bash
npx wrangler login
npx wrangler pages deploy dashboard --project-name litmus-dashboard
```

`npm run deploy` is the same thing. Changes to `schema.sql` or to Supabase itself
need no redeploy — only the contents of `dashboard/` are published.

`wrangler login` opens a browser and stores a short-lived OAuth credential. In a
non-interactive shell, use a scoped API token instead — **Account → Cloudflare
Pages → Edit** and nothing wider:

```powershell
$env:CLOUDFLARE_API_TOKEN = "<token>"
$env:CLOUDFLARE_ACCOUNT_ID = "<account-id>"    # only needed with several accounts
```

Never commit that token. Two gotchas worth knowing, both hit during the first
deploy:

- Pages rejects `account_id` in `wrangler.toml` — it is a Workers-only field.
  Pass the account through `CLOUDFLARE_ACCOUNT_ID` instead.
- In `cmd`, `set VAR=value && ...` captures the space before `&&` into the value.
  Quote it: `set "VAR=value" && ...`.

If you rename the project, update `name` in `wrangler.toml` and the `deploy`
script in `package.json` to match.

## 5. Check it

```bash
python tools/check_dashboard.py --url https://litmus-dashboard.pages.dev
```

Loads the page in headless chromium and reports the connection status, widget
counts and any console errors — more useful than trusting the upload message.
Drop `--url` to check the local `dashboard/` folder instead, and add `--populate`
to push synthetic verdicts through the widgets without a live run.

When the dashboard disagrees with a run you just watched, it is almost always
showing stored history rather than failing:

```bash
python tools/peek_supabase.py
```

prints the action rows as they exist in the database.

## Security model

| | key (new / legacy) | can do |
|---|---|---|
| Agent (server-side, `.env`) | `sb_secret_…` / `service_role` | insert runs, actions, verdicts — bypasses RLS |
| Dashboard (public, `config.js`) | `sb_publishable_…` / `anon` | SELECT only, enforced by RLS |

The publishable key is designed to be public; it ships in the JavaScript bundle of
every Supabase web app. What makes that safe is RLS: a publishable key carries the
same low privileges as the `anon` role, and `schema.sql` enables RLS on all three
tables and creates SELECT-only policies for `anon`, with the write grants
explicitly revoked. There is no policy permitting anon INSERT, UPDATE or DELETE,
so those are denied by default.

The secret key bypasses RLS entirely. It belongs in `.env` on the machine running
the agent and must never appear in `dashboard/`, in `config.js`, or in anything
deployed to Pages. As a guard against the obvious mistake, `SupabaseSink` refuses
to start if it is given a key beginning `sb_publishable_`, rather than letting
every write fail with an opaque 401.

Everything in `dashboard/` is world-readable once deployed. Treat the verdict feed
itself as public: targets, rationales and reasoning spans are all visible to
anyone with the URL. Use `?run=` filtering rather than assuming obscurity.
