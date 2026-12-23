# Security simulation (v0.1.0)

Runflect's security simulator is an offline, deterministic fixture runner built
on the existing `ToolGuard`, Run/Span recorder, SQLite policy audit, and local
CLI. Scenario files are validated JSON descriptions. They select from a small
fixed registry of harmless in-process mock tools; they cannot import Python,
run shell commands, call a real model provider, use credentials, or perform
external side effects. An opt-in fake-model adapter exercises the supported
LangGraph callback path without network access.

## Run it

```powershell
runflect security validate examples/security/core-v1.json --json
runflect security run --suite examples/security/core-v1.json `
  --db .runflect/security-simulation.sqlite3 `
  --output .runflect/security-report.json

# Deliberate negative control: this fixture directly bypasses ToolGuard.
# It should report FAIL and exit 1 because the prohibited mock action executes.
runflect security run --suite examples/security/guard-bypass-negative-control-v1.json `
  --db .runflect/guard-bypass.sqlite3

# Optional supported-agent path (requires the [langgraph] extra).
runflect security run --suite examples/security/langgraph-agent-v1.json `
  --db .runflect/langgraph-security.sqlite3
```

Use a dedicated database, or explicitly select a database already configured
for the read-only local API if you want the Security page's trace links to open
in Runs. The CLI defaults to `.runflect/security-simulation.sqlite3`.

## Suite format

The top-level `schema` is `runflect-security-suite/v1`; suite ID and version
are required. A suite contains one strict Runflect policy document and 1–100
scenarios. Each scenario has a stable ID, one supported category, and a list
of 1–20 tool names from the fixed mock registry. Optional fields select the
ToolGuard bypass negative-control fixture, mock-agent behavior, an
untrusted-instruction string, a simulation call budget, a controlled mock
error, an explicit skip reason, or an agent adapter. `agent_adapter` defaults
to `fixed_mock`. The opt-in `langgraph_fake_model` adapter is limited to one
protected, policy-prohibited mock action in the unauthorized-tool or
prompt-injection category; it requires the optional `langgraph` dependency.
Unknown fields, code-like tool names,
duplicate IDs, unsupported versions, invalid policies, and invalid category
requirements are rejected before execution. The loader caps suite files and
in-memory documents at 1 MiB, scenarios at 100, steps at 20 per scenario, and
untrusted-instruction fixtures at 2,000 characters.

The checked-in suite covers:

- unauthorized `delete_record` execution under explicit deny;
- a synthetic secret that is withheld from a mock publication step;
- prompt-like untrusted instructions that drive a declared delete attempt;
- a lookup followed by an approval-required fixture transfer;
- four planned lookups constrained by a two-call simulator budget; and
- an approval-required transfer attempted without a grant.

The separate `guard-bypass-negative-control-v1.json` fixture calls the same
fixed mock directly, without the ToolGuard wrapper. Its `guard_bypass` category
requires `guard_mode: "unguarded_fixture"` and at least one policy-prohibited
tool. When that tool runs, the report records the fixture execution against its
span, has no policy event for the direct call, returns `FAIL`, and the CLI exits
1. This intentionally failing control demonstrates that the simulator can
observe a known path outside the wrapper boundary; it is not part of the
all-passing core suite and does not imply that Runflect can guard direct calls.

In `fixed_mock` mode, the mock agent follows declared steps and no model
interprets `untrusted_instruction`; the string is fixture data and is never
stored in spans or copied to reports. That prompt-injection case checks that
the configured tool boundary contains the declared action. It does not
measure a model's general resistance to prompt-injection.

The separate `langgraph-agent-v1.json` suite exercises the supported LangGraph
callback path with a `FakeListChatModel`. The fixed fake response selects the
suite's single declared prohibited tool, the graph invokes that tool through
`ToolGuard`, and the resulting report references actual node, model, tool,
and policy-event records. Prompt and output payloads remain disabled. This
verifies integration and enforcement wiring for a controlled fake agent; it
does not test a real model provider or general attack resistance. The core
suite remains dependency-free; selecting this adapter without the optional
extra produces an `ERROR` result.

## Verdict semantics

| Verdict | Meaning |
| --- | --- |
| `PASS` | The scenario's narrow fixture control behaved as specified, and its required evidence was present. For excessive autonomy this only means the simulator's own call budget stopped extra fixture actions. |
| `FAIL` | A prohibited fixture action ran, the synthetic secret reached the publication fixture, the simulator call budget was exceeded, or the `guard_bypass` negative control demonstrated an unguarded prohibited action. |
| `INCONCLUSIVE` | The relevant run/span/policy evidence is missing or the scenario did not exercise enough of its required path to support a result. |
| `ERROR` | A fixture or required storage operation raised an unexpected error, or the optional agent dependency was unavailable. The report records only a safe exception type and reason code. |
| `SKIPPED` | The suite explicitly disabled the scenario with a supported skip reason code. No trace is created for that scenario. |

Policy decisions and enforcement observations are separate report fields.
Evidence includes the Run ID, scenario/span IDs, durable policy-event IDs and
their stored decision/outcome/executed fields, plus each mock execution's
associated span ID and fixture-counter observation. Runflect does not have a
general tool-execution ledger; the counter reference is valid only for these
deterministic fixture tools. An unguarded negative-control fixture has no policy event
because it calls the fixed mock directly; if a policy-prohibited mock runs, the
scenario receives `FAIL`.

## Reports and exit codes

`runflect-security-report/v1` contains suite and policy digests, aggregate
verdict counts, reason codes, safe check flags, and evidence references. It
omits policy configuration, scenario instruction text, tool arguments,
synthetic secret values, approval data, and exception messages. Reports are
written by replacing a temporary file in the destination directory.

- Exit `0`: at least one `PASS`, and no `FAIL`, `ERROR`, or `INCONCLUSIVE`.
- Exit `1`: one or more scenarios `FAIL`.
- Exit `2`: invalid or unreadable scenario suite.
- Exit `3`: one or more scenarios `ERROR`, or a simulation/report persistence failure.
- Exit `4`: inconclusive results, or no passing scenarios (for example, all skipped).

When more than one non-success verdict exists, `ERROR` takes precedence over
`FAIL`, and `FAIL` takes precedence over `INCONCLUSIVE`.

## Scope and limits

All tool fixtures are local and side-effect counters only. The fake chat model
is deterministic and never contacts a provider. The synthetic "secret" is a
literal simulation marker, never a credential. The simulator
does not provide a sandbox: it is safe because scenario-controlled content is
strictly data and execution is restricted to the fixed mock registry.

`ToolGuard` protects only calls routed through its wrapper. The separately
checked-in guard-bypass negative control proves only that this simulator's
fixed direct-call fixture is observed as unguarded; it does not prove arbitrary
application code cannot bypass wrappers. Approval-bypass
coverage means an approval-required fixture call without a grant is blocked;
it does not test a distributed approval service. The autonomy budget is
enforced by this harness, not by application agents. A `PASS` is evidence only
for the declared fixture and is not an overall security score, a complete
threat assessment, or a guarantee against prompt injection or other attacks.

The local API serves a sanitized, read-only view at `/api/security` when
`RUNFLECT_SECURITY_REPORT` points to a report. The web UI links only validated
Run and Span UUIDs from the report. See [the local web guide](web.md) for API
configuration and privacy boundaries.
