# Runflect CLI 2.0

The CLI keeps the `runflect` import package and executable. The distribution
metadata now uses the normalized name `runflect`. PyPI returned HTTP 404 for
both `runflect` and the former metadata name `runflect-ai` on 2026-10-16. No
distribution is published from this checkout, so `pip install runflect` is a
future post-release command; clone the repository and install its root in
editable mode for current use. No old distribution has been published, so no
migration package or overlapping distributions are needed.

The rename changes only packaging metadata and install-extra hints. Existing
Python imports, the `runflect` console script, SQLite schema, report schemas,
command names, and established command exit codes remain in place. The
project has no license file or named maintainer in the repository; license and
maintainer metadata were not invented. Select those before publishing.

## Design and global behavior

The terminal renderer is standard-library-only. It uses compact cyan headings
and semantic status colors only on an interactive TTY. `NO_COLOR`, `TERM=dumb`,
redirected output, and `--no-color` disable ANSI. Tables use ASCII characters;
there are no box-drawing or emoji requirements. JSON is compact and written to
stdout without banners or color. Diagnostics go to stderr. No network, model,
database, or optional integration initializes for help/version; the homepage
opens an existing trace database read-only and does not create one.

Global options go before a command: `--db PATH`, `--json`, `--no-color`,
`--quiet`, `--verbose`, and `--debug`. Existing leaf-level `--db` and `--json`
options remain available where they existed. `--db` is rejected for commands
that do not read a database. `--quiet` suppresses successful
human summaries, while errors and requested JSON remain visible. `--verbose`
reports the selected command and database path on stderr. `--debug` exposes an
unexpected-error traceback; ordinary operational errors remain concise.

## Command capability and compatibility matrix

| Command | Current workflow and options | Output / normal exit behavior |
| --- | --- | --- |
| `runflect` | Read-only homepage; shows actual DB state, recent persisted runs, capability groups, next commands, and first-trace guidance. Supports global `--db` and `--json`. | Missing/empty DB is a successful status view; malformed/unreadable/permission-denied DB returns 1. No activity is fabricated. |
| `runflect list` | Real run rows with short ID, status, start time, duration, span count, and name. `--limit` (1–1000, default 20), `--offset` (0–1,000,000), `--status`, literal `--name`, `--sort started\|name\|status`, `--ascending`, `--db`, `--json`. | Missing DB returns 2; empty results return 0. JSON distinguishes `missing`, `empty`, and `available`, and carries `next_offset`. |
| `runflect show RUN_ID` | Run metadata, nested spans, status/timing, safe payloads, and policy decisions. `--span-limit` (1–5000, default 500), `--db`, `--json`. Legacy payload keys and recognizable secret token patterns are redacted again at display time. | Missing DB or run returns 2. Span and policy-event output is bounded; JSON retains parent IDs and marks truncation. |
| `runflect policy validate FILE` | Strict policy validation. | 0 when valid; invalid input returns 2. `--json` remains supported. |
| `runflect policy import FILE` | Imports an immutable revision; does not activate it. | 0 on success; invalid file returns 2; operational database errors return 1. |
| `runflect policy history POLICY_ID` | Shows revision and explicit active-version history. | 0 on success, including no stored revisions; malformed history returns 2 and database errors return 1. |
| `runflect policy evaluate POLICY_ID VERSION --scenarios FILE` | Evaluates decisions offline without executing policy tools. | 0 passed, 1 scenario failure, 2 invalid input, 1 operational failure. |
| `runflect policy activate POLICY_ID VERSION` | Explicit local state change selecting an imported revision. | 0 success; missing/invalid revision 2; database error 1. ToolGuard applies only to calls made through its wrapper. |
| `runflect bench run` | Bundled or custom suite. Supports `--suite`, `--output`, `--json`, repetitions, warmup, and 1–20 fresh processes. Human output includes configuration pass counts and latency summaries. | 0 enforced cases pass; 1 scenario failure; 2 invalid suite; 3 infrastructure failure. |
| `runflect bench baseline save` | Validates a report and writes a minimal baseline. | 0 success; 2 invalid report; 3 read/write failure. JSON schema is unchanged. |
| `runflect bench compare` | Compares report compatibility and scenario outcomes; supports regression, pass-rate, and optional P95 thresholds. | 0 pass; 1 threshold failure; 4 inconclusive timing gate; 2 invalid input; 3 I/O failure. |
| `runflect security validate SUITE` | Strictly validates a versioned fixture suite. | 0 valid; 2 invalid suite. |
| `runflect security run --suite SUITE` | Runs only in-process mock tools and writes evidence to SQLite and optionally a report. Human output lists verdict counts and each scenario. | 0 all pass; 1 a fixture fails; 3 execution/report error; 4 inconclusive or no passing result; 2 invalid suite. |
| `runflect supply-chain scan PATH` | Offline scan of recognized files; displays files/nodes/edges, counts by severity, coverage limitations, and up to 30 findings with locations and available remediation. `--output`, `--json`, `--fail-on`. | 0 below threshold; 1 threshold finding; 2 invalid path; 3 report I/O error. Still a bounded inventory, not a complete SBOM or advisory audit. |

All command and leaf help pages have examples and boundaries. Invalid arguments
use argparse's nonzero usage path with a pointer to the relevant help. Normal
unexpected errors return nonzero; `--debug` is the only option that prints a
traceback.

## Windows PowerShell acceptance

From the repository root:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[langgraph,web,supply-chain]"
runflect --version
python -m runflect --version
runflect
python examples/quickstart.py
runflect list --limit 10
runflect show RUN_ID
runflect bench run --repetitions 1 --warmup 0
runflect security run --suite examples/security/core-v1.json --json
runflect supply-chain scan . --fail-on high
```

Replace `RUN_ID` with one printed by `runflect list`. The source checkout
installation is the supported onboarding path until publication. `runflect`
and `python -m runflect` share `runflect.cli.main`; the wheel acceptance check
must verify the installed console entry point after building the distribution.
