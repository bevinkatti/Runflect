# Runflect Web (v0.1.0)

The `web/` project is an optional local interface for data already recorded by
the Python SDK and explicit local reports. It includes a public landing page, an
Overview dashboard, a run list and trace explorer, read-only policy history, a
Bench report viewer, and a Supply Chain scan report view.
It does not execute tools or change policy state.

Overview reads configured Bench comparison, Security simulation, and
Supply Chain report files through their existing read-only endpoints. It shows
actual report counts, while missing files and unavailable endpoints remain
distinct from a zero count. Run success and failure totals are all-time counts
from the selected SQLite database, not a rolling reliability rate.
The Overview's Reliability panel separately queries `GET /api/reliability`
with a 7, 30, or 90 day UTC window for run status rates, stored span durations,
and optional model cost attribution. The response is capped at 10,000 records
and labels truncation. Cost requires an explicit local versioned pricing file
through `RUNFLECT_PRICING_CONFIG`; without it the amount stays unavailable.
See
[`reliability.md`](reliability.md) for the exact denominator and percentile
semantics.

## Requirements

- Python 3.10 or newer for Runflect.
- Node.js 20.9 or newer for Next.js 16.4 ([Next.js installation requirements](https://nextjs.org/docs/app/getting-started/installation)).
- The `web` Python extra for the local API.

The web dependencies are isolated from the core Python package. Install them
once when using the local interface:

```powershell
cd E:\VsCode_\Runflect
.\.venv\Scripts\python.exe -m pip install -e ".[web]"
cd web
npm ci
```

The checked-in `web/package-lock.json` pins the frontend dependency tree. The
frontend uses Next.js App Router, TypeScript, Tailwind CSS 4, and Lucide React.

## Start local development

Use two VS Code terminals. The API and frontend can then be stopped
independently with Ctrl+C, and each terminal keeps its own logs.

Terminal 1, at the repository root:

```powershell
cd E:\VsCode_\Runflect
.\.venv\Scripts\Activate.ps1
runflect-web-api
```

Terminal 2, in `web/`:

```powershell
cd E:\VsCode_\Runflect\web
npm run dev
```

Open `http://localhost:3000`; the workspace is at `/dashboard`. The API uses
`127.0.0.1:8765`, binds to loopback, and defaults to the checkout's
`.runflect\traces.sqlite3` and `.runflect\bench-report.json`. These development
paths are resolved from the source checkout, not the shell's current directory.
The report is never generated automatically; a missing report
continues to show the empty state.

The frontend's committed development fallback points to
`http://127.0.0.1:8765`. To override it, set `NEXT_PUBLIC_RUNFLECT_API_URL`
before starting Next.js. For a local-only Next.js override file, use
`web/.env.local`; that file is ignored by Git.

Next.js development mode allows `127.0.0.1` as an additional dev-server origin
so its HMR resources work when the site is opened through that loopback alias.

Explicit backend environment configuration takes precedence. For example, in
the API terminal set paths before `runflect-web-api`:

```powershell
$env:RUNFLECT_DB = "E:\data\my-traces.sqlite3"
$env:RUNFLECT_BENCH_REPORT = "E:\data\my-bench-report.json"
$env:RUNFLECT_SUPPLY_CHAIN_REPORT = "E:\data\my-supply-chain-report.json"
```

Relative explicit paths are resolved from the API process's current directory.
The API port remains configurable with `RUNFLECT_WEB_API_PORT`; its default is
`8765`. Allowed origins can be set with `RUNFLECT_WEB_ORIGINS`, restricted to
the supported localhost origins. The `runflect-web-api` entry point has no CLI
arguments; these environment variables are its override mechanism. To use the
same database for SDK writes, set `RUNFLECT_DB` in the process running the
instrumented application as well. Outside a source checkout, the SDK keeps its
existing `~/.runflect/traces.sqlite3` fallback.

Stop each service with Ctrl+C in its own terminal. For a production frontend
build, use `npm run build` and then `npm run start -- --hostname 127.0.0.1`.

## Browser end-to-end tests

The Playwright suite uses Chromium, builds the production frontend, and starts its own Next.js server plus
isolated populated and empty API fixtures on ports 13000, 18765, and 18766. It
creates a temporary SQLite database and versioned report files; it does not
read the developer's `.runflect` data. With the repository Python environment
active and the web dependencies installed, run:

```powershell
cd E:\VsCode_\Runflect\web
npx playwright install chromium
npm run test:e2e
```

If Python is not available on `PATH`, set `RUNFLECT_E2E_PYTHON` to the path of
the Python executable that has the `web` extra installed. The test servers are
stopped by Playwright when the suite exits.

## Troubleshooting

- If `runflect-web-api` is not found, activate the repository `.venv` and
  install the optional API extra with the first-time setup command above.
- If `npm` or `node` is not found, install a supported Node.js release (20.9+
  for Next.js 16.4), reopen VS Code, and run `npm ci` in `web/`.
- If PowerShell blocks `npm.ps1` under its execution policy, use `npm.cmd run
  dev` in the frontend terminal; it invokes the same npm script without changing
  the machine's execution policy.
- If port `8765` or `3000` is occupied, stop the process that owns that port or
  change the API port and update the frontend URL and allowed origin together.
- If the UI reports an API connection error, confirm the API terminal is still
  running and that `NEXT_PUBLIC_RUNFLECT_API_URL` does not point elsewhere.
- If the dashboard has no traces, check which database the instrumented app
  writes to; set `RUNFLECT_DB` consistently when needed. A missing Bench report
  is expected until one is generated with `runflect bench run --output
  .runflect/bench-report.json`.

## Data and privacy boundary

The API opens SQLite using read-only URI mode and never initializes or migrates
the database. It uses only known Runflect tables and returns explicit response
models. A missing database produces empty dashboard and policy states. A
malformed or unsupported database produces a bounded error response.

The run explorer returns IDs, timestamps, status, duration, parent-child span
links, a bounded allowlist of scalar attributes, and error types. It does not
read or return span input/output JSON, exception messages, policy contents,
approval grants, request digests, or approval supplied/requested fields. Obvious
credential-shaped values in labels and approved metadata are discarded; key
allowlisting and token-shaped string checks cannot identify every secret hidden
inside arbitrary text. Keep sensitive values out of names and attributes when
recording data.

Policy views expose immutable revision identifiers, version, digest, active
state, validation status, and sanitized decision events. They do not expose the
policy JSON or update/activation endpoints. Bench displays allowlisted data
from a configured `runflect-bench-report/v1` JSON report. It does not use
the checked-in sample report as live data.

The Bench page can also display a persisted `runflect-bench-comparison/v1`
artifact from `RUNFLECT_BENCH_COMPARISON` via the read-only
`/api/bench-comparison` endpoint. Create it explicitly with `runflect bench
compare`; the page never launches a benchmark or comparison. The API returns
sanitized scenario regressions, improvements, pass-rate deltas and gate status.
It does not link Bench IDs to traces because the benchmark report does not
provide evidence of that relationship. Missing reports show an empty state;
invalid configured report files return a generic service error without file
contents.

The Supply Chain page reads a report produced by `runflect supply-chain scan`.
The API joins a span only when the span explicitly records `component.id` equal
to one unique report node ID; the response includes the exact span/run evidence
and `explicit_component_id` matching method. The UI links components and
findings to those spans. This is caller-supplied attribution, not proof of
causality, package installation, or dependency reachability. Tool names,
policy events, old traces, and malformed IDs do not establish a link. See
[the scanner guide](supply-chain.md) for the identity model and limits.

For a first linked trace, run `python examples/quickstart.py`, scan this checkout
with `runflect supply-chain scan . --output .runflect/supply-chain-report.json`,
and configure `RUNFLECT_SUPPLY_CHAIN_REPORT` to that file before starting the
API. The example's `compose-answer` span explicitly records
`file:examples/quickstart.py`. The matching report node makes that span
navigable from Supply Chain; the link means the application asserted that
identity. Other spans and findings remain unlinked unless their IDs also match
uniquely.

The Security page reads a `runflect-security-report/v1` file selected by
`RUNFLECT_SECURITY_REPORT`. It displays sanitized verdicts and links to Run and
Span references only when the report contains valid UUIDs. It never executes
the scenarios. Run `runflect security run --suite ... --db <database>
--output <report>` and configure `RUNFLECT_DB` to the same database if you want
the trace links to resolve in the browser. The local API exposes only GET and
sanitizes the report to known verdict and evidence fields.

Run detail is also the current investigation view. It joins a security scenario
only when its report contains the same Run UUID, shows a scenario span only
when that Span UUID belongs to the run, and shows a supply-chain relationship
only for the exact unique component ID attribution returned by the API. Policy
events already carry their owning Run UUID and are shown with that trace.
Missing relations stay unknown. Bench comparisons do not contain a verified
trace relationship and remain separate; the interface does not infer causes or
claim deterministic replay.

On Python 3.10, install the `supply-chain` extra as well as the `web` extra so
the scanner can parse TOML inputs. Python 3.11 and later use the standard
library parser.

There is no authentication in this local-only release (`v0.1.0`). Loopback binding, strict
Host validation, and exact CORS origins reduce accidental exposure and common
DNS-rebinding access paths; they are not a substitute for isolation from other
processes running as the same user. Do not bind this API to a LAN or public
interface. The web server and API are independent processes. See the [local
threat model](threat-model.md) for assets, trust boundaries, tested controls,
and unsupported security claims.

## Development and tests

From the repository root, run the Python suite with the optional API extra
installed. From `web/`, run the frontend checks:

```powershell
python -m unittest discover -s tests -v
Set-Location web
npm run typecheck
npm run build
```

`tests/test_web_api.py` exercises missing and unsupported databases, current
SQLite data, trace parentage, field exclusion, report mapping, pagination, Host
validation, and CORS behavior. The API is read-only and exposes no tool
execution or policy mutation operation.
