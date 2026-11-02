# Aegis Swarm

Multi-agent AI security testing for startups. Upload a codebase (zip); specialised agents map its
routes and auth, reason over findings, and produce a Launch Readiness Score (0-100).

Currently implemented: **Recon Agent** (language/framework detection, route + auth discovery,
Gemini risk analysis), **SAST Reasoning Agent** (Semgrep + Gemini triage), **Spec-Conformance Agent**
(checks the code against its own README/spec), **Exploit-Chain Agent** (combines findings into attack
chains), **Test-Gen Agent** (turns findings into runnable security regression tests), LangGraph
orchestrator (dependency -> recon -> sast -> spec -> chain -> testgen -> score -> remediation), SQLite storage, REST API, and a
Next.js dashboard (drag-and-drop upload, colour-coded launch score, findings by severity, attack chains, spec
violations, generated tests with zip download, and a scan-history sidebar).

Launch score: starts at 100; each finding costs critical 20 / high 10 / medium 5 / low 2 (info is
free). Findings that point at the same file and line count once (the worst one), because that is one problem
reported by several agents or rules. Each agent (recon, SAST, spec, dependency, ...) can take at most 25 points off
in total, so one noisy agent cannot zero the score alone. Attack chains are shown but cost nothing: they restate
findings that are already counted. 0-40 red, 41-70 amber, 71-100 green. See `compute_score` in `orchestrator/graph.py`.

## Quick start (Windows)

```bat
.\start.bat      :: backend (own minimised window, :8000) + frontend (this window, :3000)
.\stop.bat       :: stops both
```

`start.bat` installs the backend venv and `node_modules` on the first run, skips anything already running,
and closes the backend window when you press Ctrl+C in the frontend. Use the `.\` prefix in PowerShell.

Demo projects to upload are in `demo/`: `demo-ecommerce.zip` (the dramatic one: three unauthenticated
payment/user/admin routes, a README that says they need auth, and a SQL injection),
`inventory-api.zip` (amber) and `notifications-service.zip` (green).

## Run the backend

```bash
cd backend
python -m venv .venv
.venv/Scripts/python -m pip install -r requirements.txt   # Windows
# source .venv/bin/activate && pip install -r requirements.txt   # macOS/Linux
```

Put your key in `backend/.env` (`GEMINI_API_KEY=...`). Without a key the Recon Agent falls back to
a keyword heuristic, so everything still runs.

```bash
cd backend
.venv/Scripts/python main.py     # http://127.0.0.1:8000, auto-reload on
```

Start it with `main.py` rather than bare `uvicorn --reload`: uploaded projects contain `.py` files,
and `main.py` excludes `uploads/` from the reloader so a scan is never killed by a restart.

## Run the frontend

```bash
cd frontend
npm install
npm run dev     # http://localhost:3000
```

## API

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/health` | liveness check |
| POST | `/projects` | multipart `file` (.zip) and optional `name`; runs the scan. A zip with a single top-level folder is unwrapped, so that folder's contents become the project root |
| POST | `/projects/github` | JSON `{"github_url": "https://github.com/owner/repo", "name": "optional"}`; downloads the repo's zipball from the GitHub API (max 50 MB; optional `GITHUB_TOKEN` in `.env` for private repos / higher rate limits), then runs the same scan. Returns `{project_id, status, name}`. Errors: 400 invalid URL, 404 not found or private, 413 too large, 429 rate limited, 502 could not reach GitHub. Only `https://github.com/` URLs are accepted and redirects are limited to GitHub hosts |
| GET | `/projects` | scan history, newest first (id, name, status, launch_score, created_at) |
| GET | `/projects/{id}` | project status + launch score |
| GET | `/projects/{id}/findings` | all findings |
| GET | `/projects/{id}/chains` | attack chains (title, severity, member `finding_ids`, steps) |
| GET | `/projects/{id}/report` | full report (includes `generated_tests` count) |
| GET | `/projects/{id}/report/download` | self-contained, printable HTML security assessment (`aegis-report-<name>.html`): cover + executive summary, testing coverage dashboard (11 categories), OWASP Top 10 grid, plain-English finding cards with fixes, attack-chain stories, remediation roadmap, verification steps, what was not tested, appendix. No JavaScript, no external files, all text HTML-escaped |
| GET | `/projects/{id}/tests` | generated tests (file name, kind, framework, runnable, note, code) |
| GET | `/projects/{id}/tests/download` | zip of the generated tests + conftest + README.txt |

Quick test: `curl -F "file=@project.zip" http://localhost:8000/projects`

## Layout

```
backend/
  agents/recon_agent.py      route + auth discovery (resolves FastAPI APIRouter / include_router prefixes), Gemini analysis
  agents/sast_agent.py       Semgrep results triaged by Gemini (drops false positives, sets real severity)
  tools/semgrep_tool.py      optional Semgrep wrapper (skipped if not installed)
  agents/spec_agent.py       README/spec vs code: 2 Gemini calls, evidence verified in code; rule-based fallback
  agents/chain_agent.py      one Gemini call finds attack chains; rule-based fallback when Gemini is down
  agents/testgen_agent.py    auth tests from templates + up to 1 Gemini call for more; static validation only
  agents/common.py           shared helpers (route-path normalisation, recon route loading, JSON parsing)
  orchestrator/graph.py      LangGraph: recon_node -> sast_node -> spec_node -> chain_node -> testgen_node -> score_node
  db/                        SQLAlchemy models (Project, Finding, AttackChain, GeneratedTest)
  api/routes.py              REST endpoints
  gemini_client.py           Gemini wrapper
```

## Gemini notes

- **Groq fallback:** set `GROQ_API_KEY` in `backend/.env` (see `backend/.env.example`). Every AI call tries
  Gemini first; if Gemini has no key, is out of quota, times out or errors, the same prompt goes to Groq
  (`openai/gpt-oss-120b`, 30 s timeout; override with `GROQ_MODEL`; if the configured model is retired a live
  one is picked automatically, as `llama-3.3-70b-versatile` was). The backend log shows
  `provider: gemini` or `provider: groq` for each call. If both fail, `GeminiUnavailable` is raised and every
  agent drops to its rule-based mode as before. With Groq configured, a short Gemini rate limit no longer
  makes the call wait: it falls back immediately.

- `gemini-1.5-flash` and `gemini-2.x` are retired. `gemini_client.py` probes the models the API
  currently lists, in parallel, once per process, and uses the newest Flash model that answers.
  Set `GEMINI_MODEL` in `.env` to pin one.
- The free tier is small (about 5 requests/minute and 20 requests/day per model). A scan makes
  1 Recon call plus 1 SAST call per 8 Semgrep results (at most 40 results are AI-reviewed).
  A short rate limit is waited out once; if Gemini stays unavailable the scan still completes:
  Recon falls back to a keyword heuristic and SAST maps Semgrep severities directly
  (ERROR=high, WARNING=medium, INFO=low). Findings say whether they were AI-reviewed.
- `google-generativeai` is deprecated upstream; migrating to `google-genai` is a future task.

## Dependency Agent

Covers OWASP A06 (vulnerable components). Runs **first**, so its findings are available to the chain agent.
Finds `requirements.txt`, `Pipfile`, `pyproject.toml` (Poetry and PEP 621), `package.json` and `package-lock.json`
(skipping `node_modules`, `.venv`, `.git`), and queries the free [OSV](https://osv.dev) API in batches of 50
(no key needed). Exact pins are checked as written; a range such as `>=1.0` or `^4.17.1` is checked at its lowest
allowed version; unpinned packages and URLs are counted but cannot be checked; a lockfile's exact versions replace
the ranges in `package.json`.

OSV lists one flaw under several ids (GHSA / PYSEC / CVE), so aliases are merged before counting. Each vulnerable
package becomes one finding (`agent="dependency"`, at most 40 per scan, worst first) with the most severe advisory,
how many more there are, and the lowest version that fixes all of them. Severity comes from the advisory's own rating
(or its CVSS v3 vector); advisories with none are treated as medium and say so. A scan that completes also saves an
info finding `Dependencies scanned: N packages`; that is what lets the report show PASS instead of NOT TESTED.
If OSV is unreachable, or there is no dependency file or no pinned version, one info finding `Dependency scan skipped
(...)` is saved and the scan carries on.

## Remediation Agent

Runs last (after scoring, so it never changes the score) and writes a concrete before/after code fix for the
most important findings. It takes up to 10 critical/high findings from the recon, SAST and spec agents (SAST first,
one per line of code, none without a file), reads about 17 lines around each (secret-looking values redacted) and asks
the model for all of them in **one** call. Every suggestion is checked before it is saved: the finding id must belong
to this project; the quoted "before" code must really exist in the file (comment-only lines may differ), so the report
never shows invented code as yours; the "after" code must parse (`ast.parse` for Python, `node --check` for JS; a
trailing block header or lone decorator is allowed); no placeholder comments such as `# add auth here`; effort must be
trivial / low / medium / high; each snippet is cut to 500 characters. Anything failing is dropped, and if the model is
unavailable the scan just has no fixes. A Groq per-minute token limit is waited out once (20 s).

Fixes are stored on the finding (`fix_before`, `fix_after`, `fix_explanation`, `fix_effort`, returned by
`GET /projects/{id}/findings`). Existing databases get the new columns automatically at startup. The dashboard shows
a **Show Fix** toggle (effort badge, red before, green after, explanation) and the HTML report's finding cards show a
"How to fix" block. Fixes are labelled AI-generated: review and test them before applying.

## Exploit-Chain Agent

Sends non-info findings, their routes and short code snippets to Gemini in **one** call and asks which
combine into a worse attack (e.g. unauthenticated route + SQL injection). Every returned chain is
validated: finding ids must exist in this project, at least 2 distinct ids, valid severity, duplicates
removed, severity never below its worst member. Steps are conceptual only: the prompt forbids code, commands,
payloads and SQL, and a filter replaces any step (or impact line) that still contains shell syntax, Python
execution, SQL payloads or similar markers with `[Step redacted — contained executable payload]`. The chain
itself is always kept.

If Gemini is unavailable or returns garbage, rule-based chains are used instead (an unauthenticated
sensitive route plus an injection / eval / command-execution finding at a flawed location, or an
unauthenticated state-changing route plus a missing-CSRF finding in the same file). They are labelled
"rule-based, not AI-reviewed" and infer reachability from file proximity only.

## Spec-Conformance Agent

Checks whether the code does what the project's own documentation says. It reads `README*`, `SPEC*`,
`REQUIREMENTS*` (not `requirements.txt`), `docs/**/*.md` and `openapi.*` (about 12k characters, README
first). With no spec it saves one info finding and skips.

LLMs tend to over-flag correct code as non-compliant, so the model's verdicts are never trusted blindly:

1. **Extract** (Gemini call 1): up to 15 concrete, checkable requirements.
2. **Gather evidence** without a model: recon's route list, a file tree, and the code snippets that best
   match each requirement. Secret-looking values are redacted before anything is sent to Gemini.
3. **Verify** (Gemini call 2, all requirements at once): satisfied / violated / not_implemented /
   cannot_determine, with quoted evidence. The prompt tells the model to answer cannot_determine rather
   than guess.
4. **Validate**: a *violated* verdict is kept only if the cited file exists inside the repo and the quoted
   code really appears in it; otherwise it becomes cannot_determine. A *not_implemented* verdict needs high
   confidence and an explanation, and is discarded if recon actually found the endpoint it calls missing.
   Only violated / not_implemented become findings (`agent="spec"`), severity capped at high (violated auth
   requirements are always high), at most 10 per scan so a poorly documented project can't zero the score.

Without Gemini (no key, quota, errors) the same documents are checked by rules, labelled "rule-based,
not AI-reviewed": an endpoint the docs call protected (auth / JWT / token / admin only / ...) that recon
found unauthenticated is a high finding, and a documented `METHOD /path` with no matching route is a
medium one (skipped if recon found no routes at all). Path styles `{id}`, `:id`, `<id>` and `[id]` are
treated as the same route. Routes missing from the docs are only counted, not reported.

## Test-Gen Agent

Turns findings into security regression tests that assert the **secure** behaviour, so each test fails
while the finding exists and passes once it is fixed.

- **Templates (no model, always run):** for every unauthenticated sensitive route (recon) and every spec
  finding "documented as protected but has no authentication", one auth test: FastAPI `TestClient`, Flask
  `test_client()` or jest + `supertest(app)`, sending no credentials and asserting 401/403. Path params get
  sample values, and the import path and app variable are found by regex. Next.js API routes and projects with
  no importable app are counted as unsupported. A router file whose app lives elsewhere, an Express app that
  is not exported, and TypeScript projects are generated but marked "not runnable" with a note.
- **AI tests (at most one Gemini call):** SAST injection/XSS, spec and validation findings that templates
  don't cover. If Gemini is unavailable you keep the template tests.
- **Validation of everything before saving:** Python must parse and pass an AST allowlist (only
  pytest / json / re / sys / pathlib / flask / TestClient / the project's own modules; no
  eval/exec/compile/getattr/subprocess/socket/shutil/requests/urllib/httpx/os, no writing `open`);
  JavaScript is checked with `node --check` plus a lexical ban list (child_process, fs, eval, Function,
  fetch, dynamic import/require, process, http/net); destructive strings (DROP TABLE, DELETE FROM, rm -rf,
  curl | sh, ...) are rejected; at most 30 tests per scan; file names are sanitised.
- Download the zip, unzip `aegis_tests/` into the root of your repo and follow `README.txt`
  (`python -m pytest aegis_tests`, or jest + supertest).

### Why the scan never executes tests (or your code)

An uploaded zip is untrusted. Importing the app to run a test would be remote code execution on the
scanner's machine, so the scan only parses and pattern-checks code and generated tests; nothing is
imported, run or `exec`'d. A canary test (an uploaded app that writes a file when imported) confirms the
file is never created. Running the tests is up to you, in your own environment. A sandboxed runner
(containers, no network) would be the safe way to automate that later.
