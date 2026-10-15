# Runflect

### Your AI agent made a decision. Can you prove why?

An agent calls a tool you didn't expect. A workflow fails halfway through. A policy change breaks behavior you thought was safe.

Now you're digging through logs, guessing what happened, and trying to reproduce a failure that may never happen the same way twice.

**Runflect helps you stop guessing.**

Record how your agent executes. Control which tool calls are allowed. Test policy decisions against repeatable scenarios. Trace failures back to observable execution evidence—all in a local-first developer toolkit.

**Observe execution. Enforce boundaries. Test before you trust.**

[Quickstart](#quickstart) · [Features](#what-runflect-provides) · [Architecture](docs/architecture.md) · [Local dashboard](docs/web.md)

> Runflect is an early-stage developer preview. It provides observability and policy enforcement at instrumented boundaries; it does not reveal hidden model reasoning or guarantee agent security.

## What Runflect provides

- **Execution traces:** a framework-neutral Python API records runs, nested spans, timestamps, durations, statuses, and bounded typed attributes in a versioned SQLite schema.
- **LangGraph tracing:** optional sync and async adapters record observed graph, node, and tool callbacks with parent-child links.
- **Tool policies:** `ToolGuard` supports allow, deny, approval-required, and configurable default-deny decisions. A decision is audited before an allowed tool is called.
- **Policy lifecycle:** strict JSON policies can be validated, imported as immutable revisions, activated explicitly, and evaluated against offline scenarios without running tools.
- **Runflect Bench v0.1:** a deterministic local suite compares baseline, policy-enforced, and recorded-and-enforced fixture runs. Its functional cases are repeatable; timing measurements are host-specific observations.
- **OpenTelemetry export:** completed traces can be explicitly exported through an OpenTelemetry `SpanExporter` supplied by the application.
- **Repository inventory:** an explicit local scan builds a versioned dependency/configuration evidence graph and reports bounded static findings.
- **Local web interface:** a read-only dashboard, run explorer, policy history, Bench viewer, and Supply Chain view read configured local reports.

## Who is it for?

- **Agent developers** who need to inspect the steps and tool calls behind a result or failure.
- **Framework and platform engineers** adding consistent execution records and policy boundaries to agent applications.
- **Teams building tool-using LLM applications** that need explicit allow, deny, approval, or default-deny behavior around tool functions.
- **Reliability, security, and evaluation engineers** who want local audit records and repeatable policy scenarios to inform debugging and review.

Runflect is a developer toolkit, not a hosted multi-user service or a replacement for application-specific security controls.

## What makes Runflect different?

Agent observability, tool permissions, and evaluation are often treated as separate concerns. Runflect brings them into one local developer workflow:

- **Understand execution:** inspect recorded runs and nested spans instead of reconstructing every failure from scattered logs.
- **Control tool access:** apply explicit policy decisions at wrapped tool-call boundaries and retain policy audit records.
- **Evaluate before activation:** test policy revisions against deterministic scenarios without executing the underlying tools.
- **Inspect declared dependencies:** scan supported manifests and configuration files, with each reported pattern tied to a source location.
- **Keep evidence accessible:** inspect local traces and benchmark reports through the CLI or optional web interface.

The goal is to make agent behavior easier to investigate and tool policies easier to review—not to claim that every failure or attack can be prevented.

## How it works

The recorder observes calls your application chooses to record. A `ToolGuard` evaluates and audits a tool decision before calling the wrapped function. Policy scenario evaluation is offline and does not invoke tools. Bench uses isolated local fixtures. The optional web API reads existing SQLite data without changing it.

```mermaid
flowchart LR
    App[Agent application] --> Guard[Optional ToolGuard wrapper]
    Guard --> Tool[Wrapped tool]
    App --> Recorder[Runflect recorder]
    Guard --> Audit[Policy audit event]
    Recorder --> DB[(Local SQLite)]
    Audit --> DB
    Policy[Policy file and scenarios] --> Offline[Offline policy evaluation]
    Offline --> DB
    Bench[Runflect Bench fixtures] --> BenchReport[Versioned JSON report]
    Repo[Explicit repository path] --> Scanner[Local static scanner]
    Scanner --> ScanReport[Versioned inventory and findings]
    DB --> CLI[Runflect CLI]
    DB --> API[Optional read-only local API]
    BenchReport --> API
    ScanReport --> API
    API --> Web[Optional local web interface]
    DB --> OTel[Explicit OpenTelemetry export]
```

## Quickstart

The core supports Python 3.10 or newer and has no mandatory runtime dependencies. From a checkout, install it and run the deterministic example:

```powershell
python -m pip install -e .
python examples/quickstart.py
runflect list --db .runflect/traces.sqlite3
runflect show RUN_ID --db .runflect/traces.sqlite3
```

The example prints the run ID; replace `RUN_ID` with that value. It writes `.runflect/traces.sqlite3` unless `RUNFLECT_DB` is set. The example records two nested workflow steps and needs no model provider or external service. You can also use the Python API directly:

```python
from runflect import run

with run("support-answer", db_path=".runflect/traces.sqlite3") as execution:
    with execution.span("retrieve-context", input={"query": "refund policy"}) as span:
        result = "Refunds are available within 30 days."
        span.set_output({"result": result})

print(execution.run_id)
```

Values are recorded only when your code passes them to `input` or `set_output`. Common sensitive mapping keys are redacted by default; see [Security and privacy](#security-and-privacy) before recording application data.

### LangGraph

Install the optional integration and run the synchronous example:

```powershell
python -m pip install -e ".[langgraph]"
python examples/langgraph_quickstart.py
```

The example builds and invokes a local LangGraph with a deterministic tool fixture, then prints run IDs for success and failure cases. Its adapter supports `graph.invoke()` and `await graph.ainvoke()` and retains existing callbacks. The async example is `python examples/langgraph_async_quickstart.py`. The supported optional dependency range is `langgraph>=1.2.14,<2.0`; see [architecture notes](docs/architecture.md#scope) for the tested integration details and boundaries.

### Policies and scenario evaluation

Run the policy example, then validate, import, evaluate, and explicitly activate a sample revision:

```powershell
python examples/policy_quickstart.py
runflect policy validate examples/policies/support-tools.json --json
runflect policy import examples/policies/support-tools.json --db .runflect/policy.sqlite3 --json
runflect policy evaluate support-tools 1.0.0 --scenarios examples/scenarios/support-tools.json --db .runflect/policy.sqlite3 --json
runflect policy activate support-tools 1.0.0 --db .runflect/policy.sqlite3
runflect policy history support-tools --db .runflect/policy.sqlite3
```

Import and evaluation do not activate a revision. Activation is a separate step. Scenario evaluation checks decisions without executing the example tools.

### Runflect Bench

Run the bundled local suite and write its complete versioned JSON report:

```powershell
New-Item -ItemType Directory -Force .runflect | Out-Null
runflect bench run --output .runflect/bench-report.json
```

The report contains scenario outcomes, metric numerators and denominators, runtime information, and host-specific timing samples. Read the [Bench report schema](docs/bench-report-v1.md) before consuming the JSON programmatically. Baseline policy bypasses are an explicit comparison control, not an enforced configuration.

### Local repository scan

Scan one repository explicitly and write a versioned inventory/findings report:

```powershell
New-Item -ItemType Directory -Force .runflect | Out-Null
runflect supply-chain scan . --output .runflect/supply-chain-report.json
runflect supply-chain scan . --fail-on high
```

The scanner reads supported Python/npm dependency files, selected Docker and GitHub Actions configuration, MCP server declarations, and literal Python model references. Findings cover specific static patterns such as non-exact dependency declarations or mutable action refs. It does not query advisories, declare packages vulnerable, verify provenance, or execute code. Coverage, unsupported formats, parse errors, evidence, and limitations are included in the report. See the [scanner guide](docs/supply-chain.md) for its exact scope and Python 3.10 TOML extra.

### OpenTelemetry

Install the optional API and SDK dependencies with `python -m pip install -e ".[opentelemetry]"`, then call `runflect.integrations.opentelemetry.export_trace(run_id, exporter, db_path=...)` with an exporter configured by your application. Export is explicit and uses already-recorded completed traces. See [OpenTelemetry export](docs/opentelemetry.md) for the mapping, privacy behavior, and failure limits.

## Run the local web interface

The web app uses Next.js 16 and requires Node.js 20.9 or newer. The read-only Python API is an optional `web` extra. Install the API dependencies in a terminal at the repository root:

```powershell
python -m pip install -e ".[web]"
New-Item -ItemType Directory -Force .runflect | Out-Null
$env:RUNFLECT_DB = (Join-Path (Get-Location) ".runflect\traces.sqlite3")
$env:RUNFLECT_BENCH_REPORT = (Join-Path (Get-Location) ".runflect\bench-report.json")
$env:RUNFLECT_SUPPLY_CHAIN_REPORT = (Join-Path (Get-Location) ".runflect\supply-chain-report.json")
runflect-web-api
```

In a second terminal, install the locked frontend dependencies and start Next.js:

```powershell
Set-Location web
npm ci
$env:NEXT_PUBLIC_RUNFLECT_API_URL = "http://127.0.0.1:8765"
npm run dev -- --hostname 127.0.0.1
```

Open `http://127.0.0.1:3000`; the landing page is at `/` and the dashboard at `/dashboard`. Generate the Bench report and repository scan with the commands above if you want those views populated. The API binds to loopback, allows only configured localhost browser origins, serves GET requests only, and does not execute tools or modify policies. It reads local Runflect data; it is not a hosted service. See the [web guide](docs/web.md) and [scanner guide](docs/supply-chain.md) for details and limitations.

## Example developer workflow

1. Record a local run with `python examples/quickstart.py` and inspect it with `runflect list` and `runflect show`.
2. Add a `ToolGuard` around calls that need policy checks, as shown in `examples/policy_quickstart.py`.
3. Store and evaluate a policy revision with `runflect policy import` and `runflect policy evaluate`; review it before explicitly activating it.
4. Run `runflect bench run --output .runflect/bench-report.json` to compare the bundled local fixtures under baseline and enforcement configurations.
5. Run `runflect supply-chain scan . --output .runflect/supply-chain-report.json` to inspect supported repository evidence.
6. Optionally inspect local traces and reports in the web app or export a completed trace to your configured OpenTelemetry exporter. Static findings are not automatically linked to a runtime trace or scenario; that relationship remains unknown unless an application records an explicit stable identifier.

The CLI supports trace listing and inspection, policy file and history operations, Bench, and `runflect supply-chain scan`. Run `runflect --help`, `runflect policy --help`, `runflect bench --help`, or `runflect supply-chain --help` for command options.

## Security and privacy

- The core recorder does not automatically inspect agent state. It stores values explicitly passed as span inputs and outputs. Common sensitive mapping keys are recursively replaced with `[REDACTED]` by default; `redact=False` disables that protection.
- Key-based redaction does not find secrets embedded in arbitrary string values. Core Run and Span exception messages are captured by default; set `capture_error_messages=False` when creating a run to omit them. Review what your application records and avoid passing data you are not authorized to retain.
- The LangGraph adapter is more conservative: input/output capture is off by default and can be opted into with `capture_inputs=True` and/or `capture_outputs=True`. It omits exception messages. Its opt-in payloads still use the recorder's key-based redaction.
- `ToolGuard` enforces policy only for calls made through its wrapper. Direct calls can bypass it. A pre-execution policy audit failure blocks a guarded tool, but a later audit or trace write failure cannot undo an external side effect. Runflect does not automatically retry tool executions.
- SQLite is local storage, not encryption or a tamper-proof ledger. Protect the database with host filesystem controls. The approval authority is in-process and is not a distributed approval service.
- The web API is a local read-only convenience with loopback and Host/CORS checks, not a complete security boundary. OpenTelemetry export is explicitly invoked, and exported data leaves the local database boundary.
- The repository scanner reads only recognized, bounded local files and does not execute code or download advisories. It omits MCP arguments/environment values and URL paths/query strings, but literal model identifiers and declared package names are included as inventory evidence. Review the report before sharing it.

Runflect is not a sandbox, does not prevent arbitrary code from bypassing wrappers, and does not guarantee secure agent behavior. See [architecture and guarantee boundaries](docs/architecture.md#boundaries-and-failure-behavior) and the [release checklist](docs/release-checklist.md#guarantee-boundaries).

## Current status and limitations

Runflect is an early-stage developer preview. The repository currently implements local Python recording and CLI inspection, sync/async LangGraph callbacks, tool policy enforcement and audit records, immutable policy history and offline scenario evaluation, Bench v0.1, explicit OpenTelemetry export, a local read-only web interface, and a bounded static repository scanner with a JSON report and UI view.

It does not currently provide provider/model runtime instrumentation, token streaming traces, cross-process checkpoint resume, policy argument constraints, distributed or durable approvals, remote ingestion, multi-user hosting, encryption, retention management, tamper-proof audit storage, known-vulnerability advisory matching, full SBOM coverage, or model provenance verification. Static repository inventory is not correlated to execution traces, tool calls, or evaluation scenarios; the relationship is reported as unknown rather than inferred. LangGraph callback coverage is limited to observed lifecycle events. Bench timing results depend on the host and workload; they are not performance guarantees. Scanner rules are limited static checks and do not determine exploitability. These features are not capabilities to rely on today.

## Development and testing

Install the optional integrations used by the full test suite, then run tests and compilation checks from the repository root:

```powershell
python -m pip install -e ".[langgraph,opentelemetry]"
python -m unittest discover -s tests -v
python -m compileall -q src/runflect tests examples
python examples/release_smoke.py
```

For the frontend, from `web/` run:

```powershell
npm ci
npm run typecheck
npm run build
```

Further project documentation:

- [Architecture and boundaries](docs/architecture.md)
- [Bench report schema](docs/bench-report-v1.md)
- [OpenTelemetry export](docs/opentelemetry.md)
- [Local repository scan](docs/supply-chain.md)
- [Local web interface](docs/web.md)
- [Release readiness checklist](docs/release-checklist.md)

## Contributing and license

This checkout does not currently include a contribution guide or a `LICENSE` file. Contribution workflow and licensing terms have therefore not been specified here; check the repository owner’s project page for current information before reusing or distributing the code.
