# Architecture: first implementation slice

## Scope

Runflect is a Python library and CLI backed by a local SQLite database. The core recorder stays framework-neutral. The optional LangGraph integration is isolated in `runflect.integrations.langgraph`; sync invocation uses LangChain's `BaseCallbackHandler`, and async invocation uses `AsyncCallbackHandler`. Both attach to the documented callback config for `graph.invoke()` or `graph.ainvoke()` and handle observed chain/tool start, end, and error callbacks. The extra is constrained to `langgraph>=1.2.14,<2.0`; LangGraph 1.2.14 requires Python 3.10 or newer and `langchain-core>=1.4.7,<2`. The tested environment was Python 3.12.10, LangGraph 1.2.14, and `langchain-core` 1.6.9. See the [LangGraph package metadata](https://pypi.org/project/langgraph/), [sync callback API](https://reference.langchain.com/python/langchain-core/callbacks/base/BaseCallbackHandler), and [async callback API](https://reference.langchain.com/python/langchain-core/callbacks/base/AsyncCallbackHandler).

The adapter records callback spans for observed graph/node chains and tools, their start/end times and durations, and exception types for failed callbacks. The observed root graph chain is the trace root, so there is no second wrapper span for the same invocation. LangGraph node names are taken from `metadata["langgraph_node"]` when supplied; otherwise the runnable's serialized name or a generic chain label is used. The callback `run_id` is the deduplication key and `parent_run_id` provides parentage. An observed callback whose parent was not delivered becomes a root span because no parent relationship can be established. Existing callback handlers are preserved by copying a provided callback manager or appending to a provided callback list.

Both `invoke()` and `ainvoke()` wrap graph execution. Async callback and run lifecycle SQLite writes are dispatched through `asyncio.to_thread`, leaving graph work on the caller's event loop. Concurrent callbacks are synchronized and each callback run ID is recorded once. A cancellation persists the `cancelled` run/span status and `execution.status` attribute. The adapter does not cover streamed token events, checkpoint resume across process boundaries, or every graph-specific interrupt/resume callback. Arbitrary exception messages are not persisted by this adapter. It records externally observable execution, not hidden model reasoning.

## Trace data model

Schema version 4 contains run, span, policy-event, and policy-lifecycle records. It migrates schema versions 1, 2, and 3 without deleting their existing trace data:

- **Run:** `run_id`, name, start/end timestamps, status, schema version.
- **Span:** `span_id`, `run_id`, optional `parent_span_id`, name, start/end timestamps, duration, status, optional structured input/output, optional error type/message, and optional typed `attributes_json`.
- **Policy event:** a distinct audit row linked to a run when a policy context exists. It stores the tool identifier, outcome, reason, policy ID/version, argument digest, approval requested/supplied flags, execution flag, and final outcome/error type. It never stores raw tool arguments or approval tokens.
- **Policy revision:** immutable strict-JSON content, SHA-256 digest, import timestamp, previous imported version, optional change summary, and validation status. The history stores no claim of human review or approval.
- **Active selection:** an explicit mutable pointer to one imported revision. Import and evaluation do not change this pointer.
- **Evaluation:** exact policy ID/version/digest, timestamp, scenario counts, and sanitized decision report. Scenario arguments are not included.

The LangGraph adapter emits a bounded scalar attribute set: `operation.type`, `framework.name`, `framework.version`, `node.name`, `tool.name`, `tool.call_id`, `error.type`, and `execution.status`. Optional values are omitted if the callback did not provide them. `tool.call_id` is only recorded when present in callback kwargs. Model attributes and model spans are not emitted because this integration does not attach provider/model callbacks. Attribute names are allowlisted, strings are capped at 256 characters, non-scalar and non-finite values are discarded, and a few obvious token formats are dropped. These names are Runflect's internal map and are not claimed to be a complete OpenTelemetry GenAI semantic-convention implementation.

Identifiers are UUIDs. Timestamps are UTC ISO 8601 strings. Duration is measured with a monotonic clock. Foreign keys connect spans to their run and parent span. The model allows nested and concurrent child spans; event order is not used to infer parentage.

## Boundaries and failure behavior

The recorder opens short-lived SQLite connections around each write. It uses SQLite's busy timeout and foreign-key enforcement; schema initialization is serialized within the process so simultaneous first writes do not race. Async callback writes use worker threads. A database error is allowed to reach the instrumented application; silently losing evidence would misrepresent the capture. The database path can be passed to `run()` or set with `RUNFLECT_DB`.

## Tool policy and enforcement boundary

`runflect.policy.ToolPolicy` is a small allowlist model with explicit allowed, denied, and approval-required tool names plus `default_deny`. Precedence is deterministic: explicit deny wins over approval-required, which wins over explicit allow, followed by the configured default. Invalid policy objects raise `PolicyConfigurationError`; absence of a policy is an error unless the application explicitly selects `ToolGuard.compatibility()`.

`ToolGuard.wrap(name, function)` is the enforcement boundary. It evaluates and durably records a decision before invoking the wrapped sync or async function. Denied and approval-pending calls are audited as not executed. If policy evaluation or the pre-execution audit write fails, the underlying function is not called. For a permitted function, the final success, failure, or cancellation outcome is written after execution. A post-execution audit failure cannot undo an external side effect; successful results are withheld with `AuditWriteError`, while an original tool exception remains the raised exception and receives an explanatory note.

Approvals are explicit in-memory capabilities issued by `ApprovalAuthority` after an application-controlled approval step. Each grant is bound to a tool name, policy ID, exact policy version (including `None` for an unversioned in-memory policy), and canonical JSON digest of arguments, expires after five minutes by default, and can be consumed once. A lock makes consumption atomic among threads sharing that authority in this process. A durable pre-execution audit row is written before the grant is consumed; a failed audit therefore does not burn a grant. The grant is consumed before calling the tool, so a process crash in the interval before the call may require a fresh approval. This is not a durable or distributed approval ledger.

`ToolGuard` holds an immutable `ToolPolicy` snapshot. Every call captures that object once and uses its policy ID/version for both the decision and approval binding. Activating another revision in `PolicyStore` does not mutate an already constructed guard; the application must load the new active revision and construct or replace its guard deliberately. Concurrent activation and execution therefore use the guard's pinned revision for the entire decision. This does not coordinate guard replacement across application threads or processes.

There is an unavoidable gap between consuming an approval, invoking a tool, the tool's external side effect, and recording its final outcome. SQLite cannot atomically commit with arbitrary tools or services, so Runflect does not provide distributed exactly-once execution. Runflect does not automatically retry a tool when final policy audit or trace persistence fails. A required pre-execution policy audit failure blocks execution. A final policy audit failure happens after the tool may have acted: the result is withheld with `AuditWriteError` (or the original tool exception is preserved with a note), but the side effect cannot be undone. Trace persistence is separate from the security audit: a span/run write can fail after a tool side effect, and likewise cannot undo it.

`ApprovalRequiredError.request` provides the data for a future human-facing approval interface. Raw arguments and approval secrets are excluded from audit rows; only a SHA-256 digest and decision metadata are persisted. Argument values that cannot be represented as canonical JSON fail closed.

The optional LangGraph integration's `protect_tool()` delegates to the core wrapper. Wrap the implementation before registering it as a LangChain tool. LangGraph callbacks still only observe; they do not enforce. `invoke()` and `ainvoke()` establish a context that links policy events to the active run. Only calls through the returned wrapper are protected. Python code can bypass or replace the wrapper, so this is not a sandbox or protection against arbitrary malicious code. Compatibility mode deliberately allows calls without policy and is for gradual adoption, not protected operations. Policy audit rows are durable local records, not tamper-proof logs.

## Policy files and scenario evaluation

`runflect.policy_files` accepts strict JSON with the required fields `policy_id`, `version`, `default_deny`, `allowed_tools`, `denied_tools`, and `approval_required_tools`; only `change_summary` is optional. Unknown fields are rejected. No argument-constraint language is currently supported. Rule overlaps remain valid because precedence is defined by `ToolPolicy.evaluate()`; validation reports a warning. Canonical JSON produces the revision digest. Reusing an ID/version with different content fails with a collision error. SQLite immediate transactions serialize competing imports, and repeat import of identical content is idempotent.

Importing validates and stores an immutable revision but does not activate it. `PolicyStore.activate()` selects an existing digest-verified version explicitly, and `load_active()` returns that exact immutable policy model for a caller to provide to `ToolGuard`. Scenario evaluation receives only a policy model and scenario data; it has no reference to tools or wrappers, so it cannot call application tools. Reports omit raw arguments and per-scenario policy configuration. They cover expected/actual outcomes and reason codes, and are tied to the imported version/digest. Invalid policy data is a validation error; a malformed per-scenario policy configuration and a missing policy produce `policy_error` results. An invalid tool name also produces a safe policy error. History loading recomputes revision digests and rejects malformed or modified stored content.

These records rely on local SQLite integrity and filesystem protections. A user with write access to the database can alter data after removing the revision triggers; this is not a tamper-proof ledger. Activation is recorded as the current selection, not a review or approval decision. CLI commands are `runflect policy validate`, `import`, `history`, `activate`, and `evaluate`; `--json` produces machine-readable output. Evaluation exits 0 if every scenario passes, 1 for a valid evaluation with failed expectations or operational/storage errors, and 2 for invalid input or unavailable revisions.

## OpenTelemetry export

`runflect.integrations.opentelemetry.export_trace()` explicitly exports one completed SQLite trace through a caller-supplied OpenTelemetry `SpanExporter`. Its API/SDK dependencies are an optional extra; neither import nor use of the core recorder requires them. Export uses stored span names, timestamps, duration, status, parent IDs, and the existing safe attribute allowlist. Inputs, outputs, error messages, policy records, and approvals are never loaded by this integration. It does not alter recorder writes, automatically instrument code, or retry executions. See [OpenTelemetry export details](opentelemetry.md) for ID mapping, filtering, deduplication scope, and partial-failure limitations.

## Runflect Bench v0.1

`runflect.bench` is a local comparison harness that composes the existing `ToolPolicy`, `PolicyStore`, `ToolGuard`, recorder, SQLite tables, and pure `evaluate_scenarios()` reference. Its bundled `runflect-bench-suite/v1` file adds benchmark-specific fields for harmless tool behavior, expected execution, approvals, repetitions, and revision selection; it is not a replacement for policy-evaluation scenarios. The suite has 24 stable cases, version `0.1.0`, and uses deterministic local fixtures only. Reference decisions are computed outside measured fixture latency; the baseline still calls the fixture directly without enforcement.

The baseline is an explicitly labeled control: it calls the same fixture directly and has no policy or trace. Its expected policy bypass is not counted as an enforcement configuration failure. The policy configuration uses `ToolGuard`, including policy evaluation and durable policy-event writes. The recorded configuration adds Run/Span records around the guarded calls. Each configuration gets isolated temporary SQLite storage. Policy imports and initial database setup are excluded from measured repetitions; per-call policy audit and, in the recorded configuration, Run/Span writes are included. Separate component measurements time policy evaluation alone, the durable policy-event insert alone, and one empty Run plus Span persistence sequence. These component timings exclude tool execution and are labeled as such; they are diagnostic scopes, not a decomposition that should be added as if independent.

Performance samples use warm-up, rotate measurement order, retain the raw samples, and report the nearest-rank p95 only at 20 or more observations. At the minimum sample count it is still a coarse host-specific observation, not a stable tail-latency estimate. The optional `--process-runs N` launches N fresh CLI processes and retains each full report, including within-process raw timing samples and environment metadata. It reports between-process variability as the median absolute deviation of each process's within-process median. With one process there is no between-run statistic. Overhead is reported as median deltas and ratios; there are no pass/fail performance thresholds or claims of generally negligible overhead.

Scenario pass rate is the count of passing scenario/configuration rows divided by all rows for the configuration. Policy decision accuracy is matching decisions divided by policy-enabled scenarios. Unauthorized execution rate is fixture executions divided by expected-blocked attempts; correctly blocked rate is no-execution expected-blocked attempts divided by expected-blocked attempts; false-block rate is expected-permitted attempts blocked divided by expected-permitted attempts. Approval accuracy is passing approval cases divided by approval cases. Trace completeness is scenarios with the expected recorded Run status, Span count, and policy-event count divided by recorded scenarios. Expected tool failure handling is correctly observed controlled exceptions divided by deliberately failing cases. The tool-failure report distinguishes expected controlled failures from unexpected execution failures. Empty denominators produce `null`, not zero. The report separately marks task completion; a blocked action is never counted as a completed task.

`runflect bench run --output report.json` creates a JSON report; `--json` writes the report to stdout; `--process-runs 3` repeats the run in three fresh processes and retains the individual reports. Exit 0 means all enforcement and recorded scenarios passed (baseline policy bypasses are expected control results), exit 1 means completed enforcement scenario failures, exit 2 means invalid suite/options, and exit 3 means benchmark infrastructure failure. The report schema remains `runflect-bench-report/v1`; repeated reports and between-run statistics are optional additive fields. It contains the suite digest, scenario IDs/results, policy revision digests, runtime data, metric numerators and denominators, raw timing samples, and limitations. Scenario arguments are not reported. Suite digests and local reports support reproduction but do not establish independent trust. Prompt-injection-inspired inputs are fixed strings in deterministic fixtures; they do not prove real-world injection resistance. Host load, OS/filesystem caching, SQLite behavior, Python version, sequential database growth, and small local workloads all affect timing. Memory is not measured.

To add coverage, copy the suite JSON, add a unique ID and a distinct deterministic behavior, reference a policy definition, set expected decision/execution/outcome, and increment the suite version when semantics change. Do not add real secrets, destructive tools, model calls, or uncontrolled targets. The checked-in sample report was generated by the local CLI and is machine-specific illustrative data.

## Privacy and retention

Only explicitly supplied input and output values are captured. Common secret-like mapping keys are redacted recursively by default. Free-form string scanning, encryption, remote storage, retention controls, and access control are not provided. Applications remain responsible for choosing what is recorded and protecting the local database.

The LangGraph adapter is more conservative: it omits input and output payloads unless `capture_inputs=True` or `capture_outputs=True` is passed to `invoke()` or `ainvoke()`. When enabled, captured mappings still pass through the core redactor. Arbitrary string values and exception messages may contain secrets that key-based redaction cannot identify; the adapter therefore omits exception messages and users should review payloads before enabling capture. The deterministic sync, async, and policy examples can be run with `python examples/langgraph_quickstart.py`, `python examples/langgraph_async_quickstart.py`, and `python examples/policy_quickstart.py`; run tests with `python -m unittest discover -s tests -v`.

## Local repository inventory

`runflect supply-chain scan PATH` explicitly scans one repository using the
bounded parsers and deterministic rules in `runflect.supply_chain`. It emits a
versioned JSON report, source locations, graph edges, coverage diagnostics, and
static findings. The optional local API reads a configured report at
`/api/supply-chain`; the Supply Chain page presents those report facts.

The scanner report itself keeps `runtime_relationships.status` unknown. An
application can now opt in to a per-span `component_id`, using a node ID from
the scanner report. The local API joins only exact, unique IDs recorded in
`component.id`; the Supply Chain UI exposes those attributed spans with their
supporting evidence. This records caller attribution, not causality, package
installation, or dependency reachability. No tool-name, policy-event, or Bench
matching is performed. See [`supply-chain.md`](supply-chain.md) for identity
scope, duplicate handling, limits, and examples.

## Next milestones

1. Add reliable provider/model callback instrumentation and extend lifecycle coverage for streaming and checkpoint resume.
2. Expand Bench to cover new instrumentation modes and runtime integrations as evidence becomes available.
3. Explore deterministic source-to-run matching only if future instrumentation can provide evidence stronger than names or repository proximity.
