# Runflect

**Local-first reliability and security evidence toolkit for AI agents.**

When an agent calls the wrong tool, fails halfway through a graph, or regresses after a policy change, scattered logs make it hard to prove what happened. **Runflect** records structured execution traces, enforces explicit tool-use policies, runs deterministic security and benchmark suites, and scans declared dependencies—all locally, with no hosted control plane or required runtime dependencies.

[Quickstart](#quickstart) · [Architecture](#architecture) · [Core modules](#core-modules) · [Live demo](#one-command-local-demo) · [Testing](#development-and-testing) · [Docs](#documentation)

> **Status:** Early-stage developer preview (`runflect` `0.1.0`, Python `>=3.10`). PyPI publication is pending; install from this repository checkout with `python -m pip install -e .`.
>
> **Boundary:** Runflect observes and enforces at explicitly instrumented boundaries. It does not reveal hidden model reasoning, guarantee prompt-injection resistance, or replace application-level security controls.

---

## Architecture

```mermaid
flowchart LR
    App[Agent application] --> Recorder[Runflect recorder]
    App --> Guard[Optional ToolGuard]
    Guard --> Tool[Wrapped tool]
    Guard --> Audit[Policy audit event]
    Recorder --> DB[(Local SQLite)]
    Audit --> DB

    Policy[Policy & scenarios] --> Eval[Offline policy evaluation]
    Eval --> DB

    Bench[Bench suite] --> BenchReport[Versioned JSON report]
    Security[Security fixtures] --> SecurityReport[Evidence-backed report]
    Repo[Repository path] --> Scanner[Static supply-chain scanner]
    Scanner --> ScanReport[Inventory & findings]

    DB --> CLI[Runflect CLI]
    DB --> API[Read-only local API]
    BenchReport --> API
    SecurityReport --> API
    ScanReport --> API
    API --> Web[Next.js dashboard]
    DB --> OTel[Explicit OTel export]
```

## Core modules

| Module / Path | Responsibility |
| --- | --- |
| `src/runflect/recorder.py` | Runs, nested spans, redaction, payload caps, and context propagation. |
| `src/runflect/storage.py` | Versioned SQLite schema, migrations, immutability triggers, and indexing. |
| `src/runflect/policy.py` | `ToolGuard` allow/deny/approval-required enforcement and audit logging. |
| `src/runflect/policy_files.py` | Immutable policy revisions, offline scenario evaluation, explicit activation. |
| `src/runflect/bench/` | Deterministic benchmark harness, metrics, baselines, and regression gates. |
| `src/runflect/security_simulation.py` | Offline mock security scenarios and unguarded negative controls. |
| `src/runflect/supply_chain.py` | Bounded static scanner for Python/npm, Docker, Actions, MCP, and models. |
| `src/runflect/integrations/` | Optional LangGraph sync/async callbacks and OpenTelemetry export. |
| `src/runflect/pricing.py` | Bounded model-cost observations from operator-supplied pricing configs. |
| `src/runflect/cli.py` | Terminal homepage, run inspection, and policy/bench/security/scan commands. |
| `src/runflect/web_api.py` | Loopback-only, read-only FastAPI backend over SQLite and local reports. |
| `web/` | Optional Next.js 16 dashboard for exploring traces, policies, and reports. |

---

## Quickstart

### 1. Install from source

```powershell
git clone https://github.com/bevinkatti/Runflect.git
Set-Location Runflect
python -m pip install -e .
```

Optional extras: `langgraph`, `opentelemetry`, `web`, and `supply-chain` (Python 3.10 TOML support).

### 2. Record and inspect your first execution

```powershell
python examples/quickstart.py
runflect list --db .runflect/traces.sqlite3
runflect show RUN_ID --db .runflect/traces.sqlite3
```

Replace `RUN_ID` with the identifier printed by the example. You can also invoke the CLI via `python -m runflect` or run `runflect` with no arguments for the workspace overview.

### 3. Explore policies, benchmarks, and security checks

```powershell
python examples/policy_quickstart.py
runflect bench run --output .runflect/bench-report.json
runflect security run --suite examples/security/core-v1.json --db .runflect/traces.sqlite3 --output .runflect/security-report.json
runflect supply-chain scan . --output .runflect/supply-chain-report.json
```

See [docs/workflows.md](docs/workflows.md) for the Python tracing API, LangGraph, OpenTelemetry export, baseline comparisons, and full workflow details.

---

## One-command local demo

Install optional web dependencies once (`python -m pip install -e ".[web,supply-chain]"` and `cd web && npm ci`), then launch both the read-only local API and the Next.js dashboard together:

**Windows PowerShell:**

```powershell
.\demo.ps1
```

**macOS / Linux / Git Bash:**

```bash
./demo.sh
```

Both launchers prefer `.venv` when present, set `PYTHONPATH=src` so local source code is always imported cleanly, seed missing `.runflect/` demo data/reports without overwriting existing files, and stop both processes on `Ctrl+C`.

- Landing page: `http://127.0.0.1:3000`
- Dashboard: `http://127.0.0.1:3000/dashboard`
- API health: `http://127.0.0.1:8765/api/health`

Optional flags/env vars: `.\demo.ps1 -ApiPort 8765 -WebPort 3000` (or `RUNFLECT_API_PORT` / `RUNFLECT_WEB_PORT_UI` in `demo.sh`).

---

## Development and testing

```powershell
# Python unit tests (uses stdlib unittest, matching CI)
python -m pip install -e ".[langgraph,opentelemetry,web,supply-chain]"
python -m unittest discover -s tests -v
python -m compileall -q src/runflect tests examples
python examples/release_smoke.py

# Frontend typecheck, production build, and Playwright E2E
Set-Location web
npm ci
npm run typecheck
npm run build
npm run test:e2e
```

---

## Documentation

- [Developer workflows & examples](docs/workflows.md)
- [CLI commands, output formats, and exit codes](docs/cli-v2.md)
- [Architecture and guarantee boundaries](docs/architecture.md)
- [Local threat model](docs/threat-model.md)
- [Bench report schema v1](docs/bench-report-v1.md) · [Regression guide](docs/bench-regression.md)
- [Security simulation](docs/security-simulation.md)
- [Supply-chain scanner](docs/supply-chain.md)
- [Local reliability & cost attribution](docs/reliability.md)
- [OpenTelemetry export](docs/opentelemetry.md)
- [Local web interface](docs/web.md)
- [PowerShell acceptance walkthrough](docs/manual-acceptance-powershell.md) · [Release checklist](docs/release-checklist.md)
- [Archived internal audits](docs/archive/README.md)

## Known boundaries

- **Enforcement:** `ToolGuard` only protects calls routed through its wrapper; approvals are in-process only.
- **Privacy & storage:** Key-based redaction only; SQLite is unencrypted local storage, not a tamper-proof ledger.
- **Evaluation:** Bench timing is host-specific; security fixtures use offline deterministic mocks, not real-provider attacks.
- **Supply chain:** Static declarations/configs only; no advisory feeds, artifact provenance, or proven runtime reachability.
- **Hosting:** Read-only loopback local API; no multi-user hosting, remote ingestion, or automatic root-cause replay.

## License

MIT License — `Copyright (c) 2026 Abhishek Bevinkatti`. See [LICENSE](LICENSE).
