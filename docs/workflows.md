# Developer Workflows & Reference Examples

This guide collects the end-to-end Runflect CLI and Python workflows moved out of the top-level `README.md` to keep the landing page concise.

## CLI command groups

| Command | Purpose |
| --- | --- |
| `runflect` | Open the terminal workspace homepage. |
| `runflect --help` | Explore commands and global options. |
| `runflect list` | List recorded agent executions. |
| `runflect show RUN_ID` | Inspect a run and its nested spans. |
| `runflect policy --help` | Policy validation, history, evaluation, and activation. |
| `runflect bench --help` | Run evaluations, manage baselines, and compare reports. |
| `runflect security --help` | Validate and execute deterministic security scenarios. |
| `runflect supply-chain --help` | Inspect local repository manifests and static findings. |

See [cli-v2.md](cli-v2.md) for output formats, global flags, and exit codes.

## Python tracing API

```python
from runflect import run

with run("support-answer", db_path=".runflect/traces.sqlite3") as execution:
    with execution.span(
        "retrieve-context",
        input={"query": "refund policy"},
    ) as span:
        result = "Refunds are available within 30 days."
        span.set_output({"result": result})

print(execution.run_id)
```

The recorder stores values only when application code passes them to `input` or `set_output`. Common sensitive mapping keys are redacted recursively by default; each payload is capped at 64 KiB, and error messages are omitted unless opted in.

## LangGraph integration

Install the optional extra (`langgraph>=1.2.14,<2.0`):

```powershell
python -m pip install -e ".[langgraph]"
python examples/langgraph_quickstart.py
python examples/langgraph_async_quickstart.py
```

Supports `graph.invoke()` and `await graph.ainvoke()`, recording observed graph, node, tool, and supported model callback events. Prompts and model responses are omitted by default.

For bounded cost observations from explicit token usage and an operator-supplied pricing file (`RUNFLECT_PRICING_CONFIG`), see [reliability.md](reliability.md#optional-model-cost-attribution).

## Policies and scenario evaluation

```powershell
python examples/policy_quickstart.py
runflect policy validate examples/policies/support-tools.json --json
runflect policy import examples/policies/support-tools.json --db .runflect/policy.sqlite3 --json
runflect policy evaluate support-tools 1.0.0 --scenarios examples/scenarios/support-tools.json --db .runflect/policy.sqlite3 --json
runflect policy activate support-tools 1.0.0 --db .runflect/policy.sqlite3
runflect policy history support-tools --db .runflect/policy.sqlite3
```

`ToolGuard` supports allow, deny, approval-required, and configurable default-deny decisions. Importing or evaluating a policy does not activate it; activation is a separate operation, and evaluation runs offline without executing the underlying tools.

## Security simulation

```powershell
runflect security validate examples/security/core-v1.json --json
runflect security run --suite examples/security/core-v1.json --db .runflect/security-simulation.sqlite3 --output .runflect/security-report.json
```

Verdicts distinguish `PASS`, `FAIL`, `INCONCLUSIVE`, `ERROR`, and `SKIPPED`. A deliberate unguarded negative control (`examples/security/guard-bypass-negative-control-v1.json`) verifies that the harness detects prohibited execution. See [security-simulation.md](security-simulation.md).

## Runflect Bench & regression comparison

```powershell
New-Item -ItemType Directory -Force .runflect | Out-Null
runflect bench run --output .runflect/bench-report.json
runflect bench baseline save --report .runflect/bench-report.json --output .runflect/bench-baseline.json --label main
runflect bench compare --baseline .runflect/bench-baseline.json --current .runflect/bench-report.json --output .runflect/bench-comparison.json
```

See [bench-report-v1.md](bench-report-v1.md) and [bench-regression.md](bench-regression.md) for schema details, thresholds, and exit codes.

## Local repository and supply-chain scanning

```powershell
New-Item -ItemType Directory -Force .runflect | Out-Null
runflect supply-chain scan . --output .runflect/supply-chain-report.json
runflect supply-chain scan . --fail-on high
```

Scans supported Python/npm manifests, Dockerfiles, GitHub Actions workflows, MCP server declarations, and literal Python model references without executing repository code or fetching advisories. See [supply-chain.md](supply-chain.md).

## OpenTelemetry export

```powershell
python -m pip install -e ".[opentelemetry]"
```

```python
from runflect.integrations.opentelemetry import export_trace

export_trace(run_id, exporter, db_path=".runflect/traces.sqlite3")
```

Export is explicit and reads completed traces from SQLite. See [opentelemetry.md](opentelemetry.md).

## Security and privacy boundaries

- **Explicit capture:** Only values passed to span `input`/`set_output` are stored.
- **Default redaction & limits:** Common sensitive mapping keys are recursively replaced with `[REDACTED]`, payloads cap at 64 KiB, and error messages are omitted by default (opt-in cap: 4,096 chars).
- **Guard scope:** `ToolGuard` only protects calls made through its wrapper; direct calls bypass it.
- **Audit semantics:** A pre-execution audit failure blocks a guarded tool. A post-execution write failure cannot undo an external side effect.
- **Local storage:** SQLite is not encryption or a tamper-proof ledger. Approvals are in-process only.
- **Web API:** Binds to loopback, allows configured localhost origins, serves read-only `GET` endpoints only, and does not execute tools or mutate policies.

See [threat-model.md](threat-model.md) and [architecture.md](architecture.md) for full guarantee boundaries.

## End-to-end developer loop

1. **Record:** `python examples/quickstart.py` → `runflect list` / `runflect show`.
2. **Protect:** Wrap sensitive tools with `ToolGuard` (`examples/policy_quickstart.py`).
3. **Evaluate:** Import, evaluate offline, and explicitly activate policy revisions.
4. **Benchmark:** `runflect bench run`, save a baseline, and compare future runs.
5. **Simulate:** `runflect security run` to verify verdicts and negative controls.
6. **Scan:** `runflect supply-chain scan .` to inspect declared dependencies and config.
7. **Investigate:** Follow exact evidence references across the CLI and dashboard.
8. **Export:** Optionally export completed traces via OpenTelemetry.

**Record → Protect → Evaluate → Inspect → Improve**
