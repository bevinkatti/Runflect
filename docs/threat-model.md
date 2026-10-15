# Runflect local threat model

**Scope:** the local Python SDK, SQLite store, policy wrapper, deterministic
security simulator, repository scanner, optional read-only API, and local web
interface in this checkout. This is a bounded design and test summary, not a
security certification or guarantee that an agent is safe.

## Assets

- Local run/span records, policy decisions and revision history.
- In-memory, one-use approval grants and the policy configuration supplied by
  the application.
- Local Bench, security-simulation, and supply-chain JSON reports.
- Source and dependency files explicitly selected for local scanning.
- The application tool's side effects and the correctness of the evidence
  Runflect records about them.

The database, reports, repository, process environment, and browser profile are
owned by the local user. Runflect does not encrypt them or provide an access
control system between users on one machine.

## Trust boundaries and controls

| Boundary | Implemented control | Evidence and limit |
| --- | --- | --- |
| Application code to recorder | Payload capture is explicit; default mapping redaction, JSON validation, size limits, typed attribute allowlist, and omitted error text. | `tests/test_recorder.py`; key-based redaction cannot find a secret embedded in an arbitrary string, and callers can explicitly disable redaction or enable bounded error capture. |
| Application tool call to policy | `ToolGuard` checks policy and persists a pre-execution decision before invoking its wrapped callable; approval grants bind to tool, policy revision, and canonical arguments and are one-use in-process. | `tests/test_policy.py`, including sync/async, exceptions, denial, audit failure, and concurrent grant use. Direct calls to the original callable bypass this boundary. |
| Tool call to audit/trace storage | Required pre-execution audit evidence is checked before execution; final audit and trace outcomes are verified. | Tests cover missing/rewritten audit rows and failures. A post-execution persistence failure cannot undo an external side effect, and no automatic retry occurs. |
| Scenario JSON to simulator | Strict versioned JSON selects a fixed mock registry; no scenario Python, shell, real provider model, network, or credentials are executed. An opt-in fixed `FakeListChatModel` uses one declared action through LangGraph and ToolGuard. | `tests/test_security_simulation.py`; the harness call budget is not an application-agent resource limit, and the fake model does not interpret attack text. |
| Repository files to scanner | Bounded, non-executing parsers and deterministic rules read recognized files; unsupported and ambiguous inputs remain explicit. | `tests/test_supply_chain.py`; this is not an advisory scanner, full SBOM, or proof of exploitability. |
| Local browser to API | API binds to `127.0.0.1`, validates Host, allows configured localhost origins, exposes GET routes only, uses read-only SQLite access, and filters report/trace fields. Queries and report rows are bounded. | `tests/test_web_api.py` and local Playwright coverage. There is no authentication; same-user processes are not isolated by loopback, Host, or CORS checks. |
| Local report files to API/UI | Version and shape checks plus field allowlists reject or omit unsupported report content. | API tests cover malformed reports and sensitive markers. The API does not make a report signed, authentic, or safe to share in full. |

## Threats considered

The implementation is designed and tested to reduce accidental payload
retention, execution of code hidden in scenario/scanner input, policy bypass
through a correctly used `ToolGuard`, reuse or scope mismatch of an in-process
approval, loss of required pre-execution policy audit, malformed persisted
trace/report handling, oversized or deeply nested Bench/security scenario
input, accidental non-loopback API exposure under the supplied launcher, and
unsupported claims from missing or ambiguous evidence.

The deterministic security suite tests selected mock cases: a guarded denied
operation that does not execute, synthetic secret handling, prompt-like fixture
instructions, a dangerous mock chain, a harness call budget, an approval
required without a grant, and a separate direct-call negative control that
demonstrates the wrapper bypass. These fixtures do not exercise a real model or
arbitrary application.

## Out of scope and execution paths outside Runflect

- Malicious or compromised application code can call a tool directly, replace
  a wrapper, or execute another path outside Runflect. Python wrappers are not
  a sandbox or reference monitor for arbitrary code.
- Runflect cannot constrain a tool's network, filesystem, account, or other
  effects unless that operation itself is placed behind the application-owned
  wrapper and its own environment is constrained.
- A same-user process can read or modify local SQLite files and reports, inspect
  process memory, or access data available to the user. Local storage is not
  encrypted or tamper-proof.
- The web API has no authentication and is not suitable for LAN, public, or
  multi-user hosting. Origin and Host checks do not isolate mutually untrusted
  local processes.
- A policy decision or trace can be incomplete if a process is terminated or
  storage fails. Evidence recorded after a tool side effect cannot reverse it.
- General prompt-injection resistance, model correctness, provider behavior,
  arbitrary plugin safety, denial-of-service resistance, dependency
  vulnerability status, and hosted deployment security are not established.

## Evidence retained

Runflect stores execution IDs, parent/child span relationships, timestamps,
status, bounded safe attributes, and explicitly captured payloads when callers
opt in. Policy audit rows store decision and outcome metadata, a canonical
argument digest, and a run reference when available; they do not store raw
arguments or approval tokens. Security reports keep verdicts and explicit Run,
Span, and policy-event references; the simulator omits synthetic secret values
and untrusted instruction text. Supply-chain reports retain bounded source
locations and static evidence. Configured Bench and report JSON files remain
ordinary local files. Retention, encryption, signatures, and secure deletion
are not provided.

## Claims supported by local tests

In the current checkout, the local suite exercises trace relationships and
malformed metadata, key-based redaction and payload omission, ToolGuard
allow/deny/approval and audit-failure paths, fixed-mock safe/unsafe security
cases, API Host/Origin/read-only/query/report filtering boundaries, scanner
coverage and ambiguous identities, and browser empty/error/privacy/mobile
states. These tests establish only the exercised code paths and fixtures. The
local tests do not establish hosted CI success, complete attack coverage,
resistance to malicious same-user code, or production deployment readiness.

See [architecture](architecture.md) for data and failure behavior,
[security simulation](security-simulation.md) for verdict semantics, and
[web guide](web.md) for local API configuration.
