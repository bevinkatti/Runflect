# Runflect Web v0.1

The `web/` project is an optional local interface for data already recorded by
the Python SDK and explicit local reports. It includes a public landing page, an
Overview dashboard, a run list and trace explorer, read-only policy history, a
Bench report viewer, and a Supply Chain scan report view.
It does not execute tools or change policy state.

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

The Supply Chain page reads a report produced by `runflect supply-chain scan`.
The API joins a span only when the span explicitly records `component.id` equal
to one unique report node ID; the response includes the exact span/run evidence
and `explicit_component_id` matching method. The UI links components and
findings to those spans. This is caller-supplied attribution, not proof of
causality, package installation, or dependency reachability. Tool names,
policy events, old traces, and malformed IDs do not establish a link. See
[the scanner guide](supply-chain.md) for the identity model and limits.

There is no authentication in this local-only v0.1. Loopback binding, strict
Host validation, and exact CORS origins reduce accidental exposure and common
DNS-rebinding access paths; they are not a substitute for isolation from other
processes running as the same user. Do not bind this API to a LAN or public
interface. The web server and API are independent processes.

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
