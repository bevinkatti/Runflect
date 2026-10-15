# Windows PowerShell acceptance walkthrough

This walkthrough uses local deterministic fixtures and an isolated temporary
database/report directory. It does not need model credentials or external
services. Run it from the repository root in PowerShell after installing the
package plus the `langgraph`, `web`, and `supply-chain` extras described in the
[README](../README.md).

## 1. Create an isolated local trace and run the offline workflows

```powershell
$demo = Join-Path $env:TEMP ("runflect-demo-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $demo | Out-Null
$env:RUNFLECT_DB = Join-Path $demo "traces.sqlite3"
$benchReport = Join-Path $demo "bench-report.json"
$benchBaseline = Join-Path $demo "bench-baseline.json"
$benchComparison = Join-Path $demo "bench-comparison.json"
$securityReport = Join-Path $demo "security-report.json"
$scanReport = Join-Path $demo "supply-chain-report.json"

python examples/quickstart.py
python examples/langgraph_quickstart.py
python examples/policy_quickstart.py
runflect --db $env:RUNFLECT_DB list
runflect bench run --repetitions 1 --warmup 0 --output $benchReport
runflect bench baseline save --report $benchReport --output $benchBaseline --label local-demo
runflect bench compare --baseline $benchBaseline --current $benchReport --output $benchComparison
$customDir = Join-Path $demo "custom-suite"
New-Item -ItemType Directory -Force -Path $customDir | Out-Null
$customReport = Join-Path $customDir "report.json"
$customBaseline = Join-Path $customDir "baseline.json"
$customComparison = Join-Path $customDir "comparison.json"
runflect bench run --suite examples/scenarios/custom-evaluation-v1.json --output $customReport --repetitions 1 --warmup 0
runflect bench baseline save --report $customReport --output $customBaseline --label custom-v1
runflect bench compare --baseline $customBaseline --current $customReport --output $customComparison
runflect security run --suite examples/security/core-v1.json --db $env:RUNFLECT_DB --output $securityReport
$langGraphSecurityReport = Join-Path $demo "langgraph-security-report.json"
runflect security run --suite examples/security/langgraph-agent-v1.json --db $env:RUNFLECT_DB --output $langGraphSecurityReport
runflect supply-chain scan . --output $scanReport --fail-on high
```

Expected results: the trace list contains `support-answer` with status `ok`,
`langgraph-success` with status `ok`, and `langgraph-failure` with status
`error`. The LangGraph success trace has nested graph/node/tool and
`FakeListChatModel` spans; its companion deliberate failure records error types
without error text. The graph uses a fixed tool and deterministic fake chat
model without contacting a model provider or network. The
Bench report has 72 scenario/configuration rows and status `passed` (the
direct-call baseline mode intentionally passes 11/24, while both enforced
modes pass 24/24); the core security suite reports six passes and the optional
LangGraph security suite reports one pass; the Policies page contains a `delete_record`
`deny` / `blocked` event with `executed=no`; and the scanner writes its versioned report and
exits successfully when there are no high-or-critical findings. Low findings
and unsupported input are still shown in its report. The custom two-scenario
suite creates six scenario/configuration rows; both enforced configurations
pass, and its baseline comparison passes for the same suite digest.

The optional LangGraph security suite records a fixed fake-model tool choice,
the actual graph node/model/tool spans, and the denied ToolGuard decision. Its
instruction and model payloads remain omitted. It requires the `langgraph`
extra and is not an attack test against a real model provider.

The regression tests also exercise the deliberate failure path: this command
passes only when the CLI returns 1 for a synthetic baseline regression and
returns 0 when the configured threshold allows it:

```powershell
.\.venv\Scripts\python.exe -m unittest `
  tests.test_bench_regression.BenchRegressionTests.test_cli_saves_baseline_compares_thresholds_and_reports_missing_baseline -v
```

Those reports are deterministic fixtures, not results from a provider-backed agent.

The following negative control should exit **1** because its direct mock call
bypasses `ToolGuard` and executes the denied fixture action:

```powershell
runflect security run `
  --suite examples/security/guard-bypass-negative-control-v1.json `
  --db (Join-Path $demo "guard-bypass.sqlite3")
$LASTEXITCODE # expected: 1
```

This demonstrates one fixed bypass path. It does not make direct tool calls
safe or extend Runflect's enforcement boundary.

## 2. Open the evidence in the local web app

Open a second PowerShell terminal at the repository root. In terminal 1, enter
`$demo` to print the temporary folder path. Paste it below so the API reads the
same database and report files, then start the optional API:

```powershell
$demo = "<paste the full path printed in terminal 1>"
$env:RUNFLECT_DB = Join-Path $demo "traces.sqlite3"
$env:RUNFLECT_BENCH_REPORT = Join-Path $demo "bench-report.json"
$env:RUNFLECT_BENCH_COMPARISON = Join-Path $demo "bench-comparison.json"
$env:RUNFLECT_SECURITY_REPORT = Join-Path $demo "security-report.json"
$env:RUNFLECT_SUPPLY_CHAIN_REPORT = Join-Path $demo "supply-chain-report.json"
runflect-web-api
```

In a third terminal:

```powershell
Set-Location web
$env:NEXT_PUBLIC_RUNFLECT_API_URL = "http://127.0.0.1:8765"
npm run dev -- --hostname 127.0.0.1
```

Open `http://127.0.0.1:3000` and check:

1. **Workspace navigation:** existing pages are grouped under Overview,
   Observe, Protect, Evaluate, and Understand. The Get started link opens the
   existing install section; the Local workspace identity is informational.
2. **Overview:** actual run, Bench, security, supply-chain, and reliability
   data appears; missing or unavailable reports are not shown as zero.
3. **Runs:** open `support-answer`; inspect its nested spans, status, timing,
   safe details, and the explicit source-component attribution.
4. **Security:** open a scenario's exact Run evidence. The page reads reports;
   scenario execution remains a CLI action.
5. **Supply Chain:** inspect coverage and low findings. Only an exact unique
   component ID explicitly recorded on a span links to runtime evidence.
6. **Bench:** view the persisted comparison. The comparison is not linked to a
   trace because the report contains no verified trace reference.

The browser's bundled isolated tests also cover missing reports, API retry,
invalid IDs, sensitive fixture markers, and desktop/mobile navigation. Run
them from `web/` with `npm.cmd run test:e2e`. See the [web guide](web.md) and
[threat model](threat-model.md) for API configuration and limits.

## Verification boundary

The core CLI sequence above was run on Windows using a disposable virtual
environment with the built wheel installed without optional dependencies. The
real quickstart wrote a trace; Bench, the passing security suite, and the
high-severity scan completed offline. The browser workflow was verified by the
local Playwright suite against isolated fixtures. A clean-machine installation
from a package index was attempted in a fresh environment on 2026-10-16 and
failed because no `runflect-ai` distribution was available. Hosted GitHub
Actions execution remains unverified in this checkout.
