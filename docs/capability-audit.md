# Runflect capability audit

This audit distinguishes implementation evidence from product claims. **Verified** means a tested implementation path exists; **Partial** means a useful path exists with a meaningful gap; **UI-only** means a visible view lacks a working data source; **Missing** means it is not implemented; **Unsafe/unsupported** means the behavior is outside the documented boundary or would be misleading to claim.

## Before this integration pass

| Area | Status | Evidence and gap |
| --- | --- | --- |
| Python recording, nested spans, redaction, SQLite migrations, CLI | Verified | `src/runflect/recorder.py`, `src/runflect/storage.py`, `src/runflect/cli.py`; `tests/test_recorder.py`. |
| Sync/async LangGraph callback tracing | Verified | `src/runflect/integrations/langgraph.py`; `tests/test_langgraph.py`. Callback observation is not policy enforcement. |
| Tool policies, approval binding/expiry/one-use grants, audit failure behavior | Verified | `src/runflect/policy.py`; `tests/test_policy.py`. Only guarded calls are covered. |
| Immutable policy revisions and offline scenarios | Verified | `src/runflect/policy_files.py`; `tests/test_policy_files.py`. Scenario evaluation does not execute tools. |
| Bench report, local fixtures, measurement and CLI exit codes | Verified | `src/runflect/bench/`, `tests/test_bench.py`, `docs/bench-report-v1.md`. Timing is host-specific. |
| OpenTelemetry export | Verified | `src/runflect/integrations/opentelemetry.py`, `tests/test_opentelemetry.py`. Export is explicit and deduplication is process-local. |
| Read-only local API and UI for traces, policy and Bench | Verified for API; Partial for browser UX | `src/runflect/web_api.py`, `tests/test_web_api.py`, `web/app/`. The API is exercised by tests; browser access was unavailable in this environment. |
| Repository/dependency inventory and explainable risk findings | Missing | No scanner, report schema, command, or interface existed. |
| Runtime trace to repository source identity | Missing | Trace schema had no repository/component identity for a reliable join. |
| Deterministic replay of arbitrary model/tool calls; provider costs/token usage | Missing | External behavior and usage/pricing are not captured as a replay or billing contract. |
| Sandboxing, tamper-proof audit, comprehensive security assessment | Unsafe/unsupported | Existing wrappers and SQLite do not establish these guarantees; see `docs/architecture.md`. |

## After this pass

| Area | Status | Evidence and remaining limit |
| --- | --- | --- |
| Reliability recorder, policies, policy history/evaluation, Bench, OTel | Verified | Existing tests remain green in the full suite and `examples/release_smoke.py` exercises local cross-component behavior. |
| Repository scan CLI and v1 report | Verified for the supported formats and rules | `src/runflect/supply_chain.py`, `src/runflect/cli.py`, `tests/test_supply_chain.py`; a real checkout scan completed. Scanner is bounded and intentionally not an SBOM/advisory service. |
| Scanner report through local read-only API | Verified | `/api/supply-chain` filters schema, row counts, identifiers, paths and sensitive values; covered in `tests/test_web_api.py`. |
| Supply Chain interface | Partial | `web/app/(workspace)/supply-chain/page.tsx` reads the real report and has missing/error/coverage states. Production build/typecheck verify compilation; visual browser testing was unavailable. |
| Stable scanner component identities | Verified | Scanner v1 node IDs are reused as the identity; package normalization/declared-versus-locked scope and duplicate-ID behavior are documented in `docs/supply-chain.md`. Colliding duplicate IDs in an API report are marked ambiguous and excluded. |
| Explicit span-to-component attribution | Verified | `Run.span(..., component_id=...)` stores the optional exact ID as the safe `component.id` typed attribute. Omission preserves old behavior; old database schema and trace IDs are unchanged. |
| Evidence-backed static component to runtime span correlation | Partial, explicit only | `/api/supply-chain` links a span only when its stored `component.id` exactly equals a unique component ID in the configured report. The UI navigates from a component/finding to that span. This is a caller assertion, not dependency reachability or causality. Tool names, policy audit, and Bench results are not joined. Correlation is bounded to the newest 10,000 attribute-bearing spans. |
| Deterministic component matching without explicit attribution | Unknown / future work | No deterministic matching is implemented. Older traces, malformed or missing metadata, unmatched IDs, and duplicate IDs stay unlinked. |
| Known-vulnerability feeds, full SBOM, provenance verification, malware analysis | Missing | No advisory source, package installation attestation, model digest verification, or binary analysis is implemented. |
| Replay, provider/model instrumentation, token/cost attribution | Missing | Not introduced by this pass. Existing measured spans and Bench timings remain the only supported duration measurements. |

## Scanner evidence scope

The scanner supports Python dependency declarations and selected lockfiles, npm manifests/lockfiles, Dockerfile/Containerfile image references and explicit root user instructions, selected GitHub Actions line patterns, MCP server configuration identity, and literal Python model references. The scanner guide at `docs/supply-chain.md` lists exact formats, limits, rules, exit codes, and parsing gaps.

Risk findings currently cover non-exact declarations, digest-unpinned container references, explicit UID 0, action refs not pinned to full commit SHAs, `permissions: write-all`, and a limited privileged pull request checkout pattern. These are static configuration checks. They do not say a component is exploitable or vulnerable. Reports include evidence and remediation text, a stable finding/rule identifier, source location, confidence, and limitations.

## Verification baseline for this pass

- Before edits: `.venv\Scripts\python.exe -m unittest discover -s tests -v` — 70 tests passed.
- Before edits: `npm.cmd run build` from `web/` — production build passed.
- Before this milestone: `.venv\Scripts\python.exe -m unittest discover -s tests -v` — 80 tests passed.
- After edits: `npm.cmd run typecheck` and `npm.cmd run build` from `web/` passed. The build generated `/supply-chain` in addition to the existing routes.
- `python -m pip wheel . --no-deps --no-build-isolation --wheel-dir <temporary-directory>` built `runflect_ai-0.1.0-py3-none-any.whl` successfully.
- A local checkout scan completed (35 recognized files, 156 nodes, 202 edges, 15 low findings, 0 parse errors). It reported a supported lockfile ambiguity as unsupported rather than guessing a resolved version.
- `git diff --check` passed. Browser automation and remote CI were not run.

The tables above preserve the historical audit results for their respective milestones. The current checkpoint is recorded below; its browser results supersede the earlier browser-unavailable notes.

## Master mission capability matrix — current checkpoint

| Capability | Status | Evidence in this checkout | Remaining work |
| --- | --- | --- | --- |
| Local execution recording, nested spans, SQLite, CLI | Implemented and verified | Recorder/storage/CLI tests; 87-test baseline passed. | Broader provider instrumentation and replay are not implemented. |
| LangGraph integration | Implemented and verified for observed sync/async callbacks | `src/runflect/integrations/langgraph.py`; LangGraph tests. | Callback coverage does not represent hidden model reasoning or every framework event. |
| Guarded tool policy, immutable revisions, audit | Implemented and verified at wrapped-call boundaries | Policy, policy-file, and audit tests; release smoke. | Direct calls bypass the wrapper; no argument constraints or distributed grants. |
| Offline policy scenario evaluation | Implemented and verified | `runflect policy evaluate`; policy file tests. | Does not execute tools or simulate an agent attack. |
| Dedicated security simulation runner | Implemented and verified for fixed offline mocks plus one LangGraph fake-model path | `src/runflect/security_simulation.py`, strict v1 suite schema, CLI, evidence report, unit and browser tests. | Does not test provider-backed agents; autonomy limit is harness-only; prompt cases are not general injection tests. |
| Bench v0.1 and versioned reports | Implemented and verified | Bench tests, CLI, report schema, release smoke. | No provider cost/token metrics. |
| Bench baseline regression workflow | Implemented and verified for deterministic scenario reports | `src/runflect/bench/regression.py`, CLI baseline/compare commands, report schema docs, API/UI persisted comparison, deliberate failing fixtures. | Only exact-compatible deterministic scenarios; optional p95 gate needs 20 samples per mode and is not a statistical test. No semantic LLM quality score. |
| Explicit OpenTelemetry export | Implemented and verified | Optional integration tests with local exporter. | Explicit export only; no live auto-instrumentation or retry queue. |
| Static supply-chain inventory | Implemented and verified for documented parsers/rules | Scanner tests, report schema, scanner page/API. | Not a full SBOM, advisory scanner, provenance verifier, or exploitability assessment. |
| Stable component IDs and explicit span attribution | Implemented and verified | `Run.span(..., component_id=...)`; schema remains compatible. | Application authors must choose and record IDs. |
| Evidence-backed component-to-span navigation | Implemented for exact, unique explicit IDs; otherwise unknown | Read-only API returns matching evidence; Supply Chain links to the specific trace span. New browser test uses the real quickstart and an isolated scan report. | Caller attribution does not show dependency use, reachability, or causality. No deterministic inference is implemented. |
| Local read-only web investigation | Implemented and browser-verified for current routes | Dashboard, Runs, Policies, Bench, Security, and Supply Chain use API data; the current 15-case browser suite includes dependency-free and LangGraph success/failure traces. Run details join only exact security run refs and explicit component span matches; policy rows link to their recorded run. Overview reads configured Bench/Security/scan reports. | Evaluation reports do not contain trace links, and no root-cause inference or safe scenario re-execution is provided. |
| Security report API and frontend | Implemented and verified | `/api/security` validates and filters report fields; Security page displays fixture verdicts and navigates to actual trace evidence. | No scenario mutation or execution exists in the web UI; running remains an explicit CLI action. |
| First-run path from example to browser evidence | Partial | Quickstart, supply-chain attribution, and security-simulation instructions have real CLI/API/UI paths. | Still a local developer workflow; no cross-platform installer or hosted onboarding. |
| Reliability, privacy and release readiness | Partial | API read-only tests, filtering tests, compile/type/build/release checks; Overview preserves missing/unavailable report states. | No retention/encryption, tamper-proof audit, broad threat simulation, or configured historical reliability windows. |
| Deterministic replay, hosted/multi-user service, remote ingestion | Missing | No implementation paths are present. | Explicitly outside the selected Phase 1 slice and several master phases. |

## Current checkpoint: Phase 1 trace-to-evidence slice

**Scope:** make the dependency-free quickstart demonstrate optional stable source attribution, execute that exact script inside the isolated browser fixture, and navigate from the resulting component evidence to the selected trace span. This is the first-run/product-integration slice of master Phase 1; it does not redesign the app or scanner.

**Dependencies:** existing core recorder `component_id` support, scanner file-node IDs, read-only supply-chain API, Next.js UI, and Playwright/Chromium. No database/schema change or new package is required. **Acceptance:** the example writes only to the fixture's temporary SQLite path; the browser sees its nested trace and safe metadata; the exact unique report ID links to the attributed span; the dependency finding with no corresponding attribution remains unlinked; malformed/empty/API-error/privacy cases remain covered. **Compatibility risk:** low because the change adds an optional attribute to one example and fragment-based selection to the existing trace page. The ID remains a caller assertion and can be misleading if an application attributes the wrong source; no causal guarantee is made.

The checked-in quickstart explicitly records `component.id=file:examples/quickstart.py` on its `compose-answer` span. That identifier is the scanner's existing normalized repository-relative file ID. The E2E fixture runs `examples/quickstart.py` as a subprocess against its temporary SQLite database, scans a deterministic fixture containing the same source-file ID, and uses the real production web server and Chromium. The browser follows the component link to the exact run/span and checks the selected span details. A separate dependency finding remains unlinked because no span explicitly attributes itself to its dependency node.

The trace page now reads the span ID in the component link's URL fragment after its API data loads, selects that span in the detail panel, and scrolls it into view. No storage migration, run/span identity change, policy behavior, or API write operation was added. The correlation remains exact caller attribution and must not be read as proof that the source file caused a particular operation.

The security runner goes beyond offline policy-decision evaluation by invoking the actual `ToolGuard` around fixed mock tools and recording trace and audit references. Its optional LangGraph fake-model path tests a supported graph integration, but it remains a deterministic fixture simulator, not a provider-backed attack harness or comprehensive security assessment. The release smoke executes the dependency-free v1 suite with temporary SQLite data.

## Current checkpoint: Security Simulation Engine vertical slice

The v1 scenario schema is strict JSON and versioned. Six categories are exercised by the checked-in core suite: unauthorized execution, synthetic secret exposure, prompt-injection-style instructions, dangerous chaining, harness call budget, and approval bypass. Only a fixed set of in-process mock tools can run. The runner uses the existing `ToolGuard`, recorder, SQLite policy audit, CLI, and the release smoke workflow. The report links durable Run/Span UUIDs and policy event UUIDs to actual fixture-counter observations; it does not invent a tool execution ledger.

The protected delete test confirms the audit event says `deny` and `executed=false`, and the mock counter confirms no protected action ran. A separate unguarded mock fixture is detected as `FAIL` when its policy-prohibited action runs. Secret material and untrusted instruction strings are absent from traces and reports. Missing references become `INCONCLUSIVE`; unexpected mock/storage failures become `ERROR`; explicitly disabled cases become `SKIPPED`.

The read-only API sanitizes `runflect-security-report/v1`; the Security page links to referenced traces. No policy, approval, or scenario mutation endpoint was added. The simulator's budget protects only the simulation harness. Core prompt-like instructions are fixture data; the optional fake model does not interpret them.

### Pre-edit baseline

- `.venv\Scripts\python.exe -m unittest discover -s tests -q` — 87 tests passed.
- `.venv\Scripts\python.exe -m compileall -q src\runflect tests examples` — passed.
- `.venv\Scripts\python.exe examples\release_smoke.py` — passed (allowed=1, blocked=1, audit_rows=2, policy_scenarios=2, bench_scenarios=72, exported_spans=2).
- `npm.cmd run typecheck` from `web/` — passed.
- `npm.cmd run test:e2e` from `web/` — passed, 12 Chromium browser tests; the command also completed the production build against isolated fixture servers.

### Post-edit verification

- `.venv\Scripts\python.exe -m unittest discover -s tests -q` — 87 tests passed.
- `.venv\Scripts\python.exe -m compileall -q src\runflect tests examples` — passed.
- `.venv\Scripts\python.exe examples\release_smoke.py` — passed (allowed=1, blocked=1, audit_rows=2, policy_scenarios=2, bench_scenarios=72, exported_spans=2).
- `npm.cmd run typecheck` from `web/` — passed.
- `npm.cmd run build` from `web/` — passed.
- `npm.cmd run test:e2e` from `web/` — passed, 13 Chromium browser tests against temporary database/report fixtures; its production build also passed.
- `git diff --check` — passed after removing build-generated `web/next-env.d.ts` changes.

The preceding entries preserve earlier phase checkpoints and historical test results. The latest checkpoint below supersedes their current implementation and verification statements.

## Current checkpoint: Phase 2 evaluation/regression and Phase 4 investigation integration

### Phase 2 — evaluation and regression

`runflect bench baseline save` validates a v1 report and writes a minimal
versioned baseline snapshot. `runflect bench compare` checks exact benchmark
and suite compatibility, compares enforced scenario outcomes, applies optional
scenario/pass-rate/p95 thresholds, writes an atomic versioned comparison, and
returns CI-usable exit codes. Deliberate pass/fail and insufficient-sample
fixtures verify these outcomes. The local Bench page reads a persisted
comparison from `RUNFLECT_BENCH_COMPARISON`; it never runs a benchmark. The
read-only API allowlists fields and does not expose raw source report values.
`examples/release_smoke.py` compares its actual local report against a derived
baseline.

This is deterministic fixture regression coverage, not general agent-quality
evaluation. Reports compare only with exact suite identity/digest and scenario
IDs. Timing gates are optional, require at least 20 samples per measured mode,
and report no statistical significance claim. Reports are local JSON artifacts,
not SQLite records or signed attestations. Evaluation run IDs are not joined
to trace IDs without evidence.

### Phase 4 — investigation evidence view

The existing run-detail route now combines the span tree and policy audit with
related configured Security and Supply Chain evidence. Security scenarios are
shown only when their report references the exact run UUID; a scenario's step
is shown against a span only when its span UUID is present in that run.
Component records appear only when the existing API's explicit, unique
`component.id` correlation matches the selected run and span. Policy history
links to a run only when its audit row contains that run UUID. The UI separates
observations from interpretation and reports missing relationships as unknown.
Browser coverage checks these joins and a related-report failure/retry path.

Bench comparison results remain separate because Bench v1 reports do not
contain a defensible recorder trace relationship. There is no inferred causal
graph, root cause analysis, or scenario re-execution. This view visualizes only
recorded parent-child spans and exact report/UUID references; it does not
provide deterministic replay.

### Latest verification

- `.venv\Scripts\python.exe -m unittest discover -s tests -q` — 104 tests passed.
- `.venv\Scripts\python.exe -m compileall -q src\runflect tests examples` — passed.
- `.venv\Scripts\python.exe examples\release_smoke.py` — passed; includes 72 Bench scenarios, a passing persisted-comparison calculation, six security scenarios, and two exported spans.
- `npm.cmd run typecheck` from `web/` — passed.
- `npm.cmd run build` from `web/` — passed.
- `npm.cmd run test:e2e` from `web/` — passed, 14 Chromium tests with isolated API/DB/report fixtures; covers Bench regressions, policy-to-run navigation, explicit component attribution, security-to-trace references, empty/error/retry, redaction, and mobile navigation.
- `git diff --check` — passed after implementation review.

### Phase 5 — initial cross-module Overview slice

Overview now reads the configured Bench comparison, Security report, and
Supply Chain scan through their existing read-only endpoints. It shows actual
regression/improvement counts, security verdict counts, and finding/component
counts, and distinguishes loading, missing, and unavailable reports from zero.
The browser test verifies populated and missing report states. This does not
add historical reliability rates or trends; Run success counts remain the
existing all-time SQLite counts, without a newly invented time window.

**Next Phase 5 task:** finish reliability integration from supported stored
values (bounded time windows for run outcomes and measured span durations),
then review scan coverage/limitations and release packaging. Do not calculate
token, cost, provider latency, or causal component risk without source data.

The reliability endpoint and Overview panel described above complete that
bounded-metrics slice. The remaining Phase 5 work is release/package verification
and a renewed scan-coverage review; a remote GitHub Actions run has not been
observed from this workspace.

## Current master-spec reassessment

| Requirement | Status | Implementation/evidence | Remaining acceptance gap and risk |
| --- | --- | --- | --- |
| Core recording, nested spans, status, timing, safe attributes | VERIFIED | Recorder/storage/API tests; isolated quickstart browser flow. Payloads are bounded to 64 KiB and exception text is off by default; oversized, unserializable, and recursive payload cases are tested. | Key-based redaction cannot identify secrets inside arbitrary strings. Explicit `redact=False` and opt-in error-message capture remain caller-controlled privacy risks; no hidden model reasoning is captured. |
| Supported framework integration | PARTIAL | LangGraph sync/async callback adapters; model callback spans record explicit model/provider labels and provider-supplied integer token counts. An offline `FakeListChatModel` invoked inside a real compiled graph is verified as a child of its node span. | Callback propagation across other graph/provider combinations remains unverified; streaming token events and cross-process resume are unsupported. Configured local estimates do not provide invoice reconciliation. |
| Policy enforcement and approval grants | VERIFIED | Scope-bound one-use grants; policy revision pins; concurrency and pre/post audit tests. New tests verify pre-execution row integrity and withhold success if final audit evidence disappears. | Verification applies at the ToolGuard boundary. Direct tool calls bypass the wrapper; same-user DB tampering is not prevented; final audit failure cannot undo an external side effect. No sandbox or approval UI. |
| Security simulation | PARTIAL | `security validate/run`, fixed mock registry, six built-in categories plus `guard_bypass`, and an opt-in `langgraph_fake_model` scenario that records actual LangGraph node/model/tool spans and a blocked ToolGuard event. | The fake model is deterministic and does not interpret instructions; real provider/model attacks, universal prompt defense, arbitrary-agent sandboxing, and general bypass coverage remain unsupported. |
| Bench evaluation/regression | VERIFIED | Versioned checked-in baseline, suite identity test, CLI pass/fail/inconclusive exits, API/UI report path, and local execution of the equivalent Bench/Security commands. | Verified only for the bundled deterministic suite. No semantic-quality score, provider cost or general-agent evaluation. Timing is descriptive and local. |
| Cross-module investigation | PARTIAL | Trace tree plus run-bound policy, exact security Run/Span refs, explicit unique component attribution, and separate Bench context. Playwright verifies joins/unknown states. | No general causal graph, no root-cause inference, no safe scenario re-execution. Evaluation-to-trace link remains unknown because Bench lacks that evidence. |
| Supply-chain inventory and correlations | PARTIAL | Bounded static scanner, report coverage, finding navigation, exact component ID API/UI join. | Not a complete SBOM/advisory/provenance tool; no inferred package reachability or exploitability. |
| Reliability observations | PARTIAL | `/api/reliability` and Overview report rolling UTC success/failure/cancel rates, span median/p95, and optional configured cost from actual stored records, bounded to 10,000 rows; no schema version change. API, empty/missing, window, timing-fallback, cost-config, and browser behavior covered. | No history beyond selected DB or service-level guarantee. Cost depends on callback usage coverage and user-supplied rates; truncated samples are marked. |
| Overview, navigation, local web | VERIFIED for local tested routes | Overview and each report view use local read-only API data; Playwright exercises populated/missing/error/retry/privacy/mobile states. | Loopback API is intended for the local user and has no authentication; not suitable for network exposure or multi-user hosting. |
| First-run onboarding and Windows use | PARTIAL | README and examples use PowerShell-ready local commands; browser fixture executes quickstart against isolated SQLite; an installed wheel ran the bundled Bench CLI. | Broader clean-machine onboarding and optional-extra installation paths remain unverified. |
| Packaging and release readiness | PARTIAL | A local wheel was built, installed into a temporary target directory, and exercised through its bundled Bench CLI; CI YAML configures regression and offline security artifact checks. | No remote CI result; GitHub-hosted artifact/action behavior remains unverified. |
| GitHub-hosted CI execution | UNVERIFIED | Workflow YAML was reviewed locally; its Bench, security, release-smoke, package, and browser commands have local equivalents. | No GitHub Actions runner result is available from this workspace. |
| Model/provider/token observations | PARTIAL | LangChain callback handler stores explicit model/provider labels and bounded integer token counts when supported callback metadata supplies them; an offline nested graph test verifies parentage and payload omission. Values are never inferred from names or latency. | Propagation through other LangGraph/provider combinations remains unverified; streaming token events are unsupported. |
| Cost attribution | PARTIAL | `/api/reliability` applies exact local rates from a bounded, versioned `runflect-pricing/v1` config to explicit input/output usage; API and UI tests cover priced, partial, no-usage, invalid-config, and absent-config states. | Provider callback coverage is incomplete; rates are operator supplied and results do not reconcile invoices or provider billing semantics. |

### Five master end-to-end workflows

1. **Connect, observe, investigate — VERIFIED for the quickstart path:** the
   browser fixture executes the actual example against temporary SQLite and
   opens its attributed span.
2. **Protect and test — VERIFIED for fixed mocks and the offline LangGraph adapter:** ToolGuard and the deterministic scenarios produce policy, tool-execution, and trace evidence without external side effects. This is not a real-provider security assessment.
3. **Evaluate and prevent regressions — VERIFIED locally:** the bundled suite
   runs against the pinned baseline, a deliberate regression fails the CLI
   tests, and reports are uploaded by the configured CI job. GitHub-hosted
   execution remains UNVERIFIED.
4. **Understand components and runtime evidence — VERIFIED for explicit IDs:**
   a scanner node links only to exact unique span attribution; unmatched
   findings remain unknown.
5. **Investigate across modules — PARTIAL:** exact run, policy, security, and
   component references are shown; Bench outcomes remain separate without a
   trace reference, and no causal or replay claim is made.

Runflect currently supports a credible major-project demonstration of its
local trace, guarded-tool, offline security-simulation, deterministic
regression, static inventory, and evidence-linked UI workflows. It does not
meet the master specification as a complete production or general-purpose
agent intelligence platform; the incomplete items in this matrix remain
material.

### Continuation verification (2026-10-16)

- `.venv\Scripts\python.exe -m unittest discover -s tests -q` — 109 tests passed. The first run exposed a timestamp-precision assertion in the OpenTelemetry test; the test now correctly permits zero-duration spans when persisted millisecond timestamps tie.
- `.venv\Scripts\python.exe -m compileall -q src\runflect tests examples` — passed.
- `.venv\Scripts\python.exe examples\release_smoke.py` — passed, including policy allow/block, audit, 72 Bench scenarios/comparison, six security scenarios, and OpenTelemetry export.
- `npm.cmd run typecheck` — passed after the reliability panel change.
- `npm.cmd run build` — passed after the reliability panel change.
- `npm.cmd run test:e2e` — 14 Chromium tests passed against isolated data; includes reliability data/window/empty/error states. This is local browser verification, not remote CI.
- `python -m pip wheel . --no-deps --no-build-isolation --wheel-dir <temporary-directory>` — passed with system Python 3.12 and its installed setuptools backend. The generated wheel installed with `pip install --no-deps --target <temporary-directory>`, included `runflect/bench/suites/v0_1.json`, and ran `python -m runflect.cli bench run --repetitions 1 --warmup 0` successfully (24/24 for each enforced mode).
- `git diff --check` — passed; Git printed line-ending normalization notices.

### Privacy boundary hardening (2026-10-16)

- `.venv\Scripts\python.exe -m unittest tests.test_recorder tests.test_web_api tests.test_opentelemetry -q` — 41 passed before the final recursive-payload additions.
- `.venv\Scripts\python.exe -m unittest tests.test_recorder -q` — 12 passed including recursive payload omission.
- `.venv\Scripts\python.exe -m unittest tests.test_web_api.WebApiTests.test_real_trace_hierarchy_policy_and_sensitive_fields tests.test_web_api.WebApiTests.test_payload_omission_status_is_visible_without_exposing_payload -q` — 2 passed.
- `.venv\Scripts\python.exe -m unittest discover -s tests -q` — 115 passed after the payload and exception-message changes.
- `.venv\Scripts\python.exe -m compileall -q src\runflect tests examples`, `.venv\Scripts\python.exe examples\release_smoke.py`, `npm.cmd run typecheck`, `npm.cmd run build`, and `npm.cmd run test:e2e` from `web/` — passed; Playwright reported 14 passed.
- `git diff --check` — passed after these changes.

Payloads now require JSON-safe values (arbitrary objects are not stringified), are byte-limited after redaction, and omit cyclic, oversized, or unserializable values without failing the recorded operation. The latest full suite covers the JSON-safety behavior; no SQLite migration was introduced.

The project `.venv` does not contain setuptools, so its initial `pip wheel --no-build-isolation` attempt could not import `setuptools.build_meta`; the system-Python wheel verification above succeeded. No GitHub-hosted workflow was run.

### Model callback evidence (2026-10-16)

- `.venv\Scripts\python.exe -m unittest tests.test_langgraph tests.test_recorder tests.test_web_api tests.test_opentelemetry -q` — 62 passed, including synchronous/async model callbacks, a local `FakeListChatModel`, explicit usage counts, malformed usage values, prompt/response omission, and attribute filtering.
- `.venv\Scripts\python.exe -m unittest discover -s tests -q` — 119 passed.
- `.venv\Scripts\python.exe -m compileall -q src\runflect tests examples` — passed.
- `.venv\Scripts\python.exe examples\release_smoke.py` — passed.
- From `web/`: `npm.cmd run typecheck`, `npm.cmd run build`, and `npm.cmd run test:e2e` — passed; Playwright reported 14 passed.
- System Python 3.12 built the wheel, installed it into a temporary target directory, confirmed the bundled Bench suite resource, and ran the installed Bench CLI successfully (24/24 for each enforcement mode).
- `git diff --check` — passed.

Model spans appear only when LangChain delivers model lifecycle callbacks to the registered handler. A compiled graph with a local `FakeListChatModel` now verifies that its model span is named distinctly and parented under the corresponding graph node, with prompt/response payloads omitted. Token counts are copied only from supported callback usage fields; they are not streamed, aggregated into reliability reports, or converted into cost. Propagation through other LangGraph/provider combinations remains unverified.

### Nested model callback correction verification (2026-10-16)

- `.venv\Scripts\python.exe -m unittest tests.test_langgraph -q` — 20 passed, including compiled sync and async graphs with a local `FakeListChatModel`; both assert model-to-node parentage.
- `.venv\Scripts\python.exe -m unittest discover -s tests -q` — 121 passed.
- `.venv\Scripts\python.exe -m compileall -q src\runflect tests examples` — passed.
- `.venv\Scripts\python.exe examples\release_smoke.py` — passed (allowed=1, blocked=1, audit_rows=2, policy_scenarios=2, Bench scenarios=72, comparison passed, security scenarios=6, exported spans=2).
- From `web/`: `npm.cmd run typecheck` and `npm.cmd run build` — passed; `npm.cmd run test:e2e` — 14 Chromium tests passed, including navigation, investigation hierarchy, reports, API errors, privacy markers, and mobile layout.
- System Python 3.12 built the wheel with `python -m pip wheel . --no-deps --no-build-isolation`, installed it into a temporary target, confirmed the bundled Bench suite resource, and ran the installed CLI: policy enforcement 24/24 and recording plus enforcement 24/24. Baseline mode was 11/24, as expected for the deliberately unguarded comparison.
- `git diff --check` — passed; Git reports only line-ending normalization notices. `web/next-env.d.ts` was restored after Next.js regenerated its build-time references.

The correction separates model callback naming from inherited graph-node metadata. Deterministic local sync and async models prove nested callback parentage; they do not establish coverage for arbitrary LangGraph shapes, provider adapters, streaming callbacks, or token aggregation.

### Guard-bypass negative-control extension (2026-10-16)

| Capability | Before | Current | Evidence and remaining limit |
| --- | --- | --- | --- |
| ToolGuard bypass simulation | Partial: an unguarded control existed only as an in-memory mutation in a unit test; no named scenario category or runnable fixture existed. | Partial, improved: strict `guard_bypass` category and a checked-in declarative negative-control suite. | `examples/security/guard-bypass-negative-control-v1.json` calls the fixed `delete_record` mock directly; the report links the actual execution counter to its span and has no policy event for the direct call. It intentionally returns `FAIL` and CLI exit 1. This demonstrates one fixed bypass path; arbitrary application bypass remains outside the guard's boundary. |

The suite validator requires `guard_bypass` scenarios to use `unguarded_fixture`
and include a tool denied or requiring approval under that suite's policy. The
runner reports `FAIL` only when the prohibited mock execution is observed;
otherwise the negative control is `INCONCLUSIVE`. The fixture is not part of
the all-passing core suite, so it does not make routine security verification
fail by design. No schema version, database, report schema, or CLI syntax
changed; the new category is additive within `runflect-security-suite/v1`.

Verification for this extension:

- `.venv\Scripts\python.exe -m unittest tests.test_security_simulation -v` — 12 tests passed, including strict negative-control validation, actual unguarded execution evidence, and expected CLI exit 1.
- `.venv\Scripts\python.exe -m compileall -q src\runflect tests examples` — passed.
- `.venv\Scripts\runflect.exe --help` — registered CLI entry point loads and lists `security`.
- `.venv\Scripts\python.exe -m runflect --help` — unsupported invocation (package has no `__main__`); use the installed `runflect` entry point.
- The preceding full baseline on this checkout was 121 tests; a full post-change run is recorded below when complete.
- At this historical checkpoint, the next action was local release/package and PowerShell first-run verification; those checks were subsequently performed and are recorded in the current verification section below. Hosted CI remains unverified.

Release verification after the guard-bypass extension:

- `.venv\Scripts\python.exe -m unittest discover -s tests -q` — 123 tests passed.
- `.venv\Scripts\python.exe -m compileall -q src\runflect tests examples` — passed.
- `.venv\Scripts\python.exe examples\release_smoke.py` — passed; see the security-simulation checkpoint above for its output.
- From `web/`, `npm.cmd run typecheck`, `npm.cmd run build`, and `npm.cmd run test:e2e` — typecheck/build passed and 14 Chromium tests passed. The last web run preceded this Python/docs-only extension; no web source changed in this extension.
- `python -m pip wheel . --no-deps --no-build-isolation --wheel-dir <temporary-directory>` — built `runflect_ai-0.1.0-py3-none-any.whl`; installed into a disposable virtual environment without dependencies; the installed `runflect bench run --json --repetitions 1 --warmup 0` returned `runflect-bench-report/v1`, `status=passed`, with 72 scenario results.
- `.venv\Scripts\runflect.exe supply-chain scan . --output <temporary-report> --fail-on high` — exit 0; 40 recognized files, 167 nodes, 217 edges, 22 low findings, no parse errors. Coverage marked `web/package.json` unsupported because the lockfile contains multiple versions without an explicit resolution; no dependency identity was guessed. The low findings were inspected and correspond to non-SHA-pinned workflow action refs and non-exact Python/npm declarations.
- `.venv\Scripts\runflect.exe --help` — passed and lists the supported subcommands. `python -m runflect --help` fails because the package does not define `runflect.__main__`; use the installed `runflect` script.
- Initial `python -m pytest -q` could not run because system Python has no `pytest`; the project's documented `unittest` suite ran successfully from `.venv`.
- `git diff --check` — passed with Git line-ending normalization notices. Next.js rewrote its generated `web/next-env.d.ts` during build; that build-only change was restored because it was clean before verification.

### Threat model and PowerShell onboarding slice (2026-10-16)

| Capability | Before | Current | Evidence and remaining limit |
| --- | --- | --- | --- |
| Product threat model | Partial: architecture and feature docs stated individual boundaries, but there was no concise asset/trust-boundary/threat inventory tied to tested claims. | Verified as documentation coverage. | `docs/threat-model.md` lists assets, trust boundaries, controls, threats considered/excluded, outside execution paths, retained evidence, and locally tested claims. It is not an independent security audit or certification. |
| First-run Windows PowerShell workflow | Partial: commands and examples existed, but there was no single acceptance walkthrough with expected outcomes. | Verified for the dependency-free core CLI; the optional real-framework example is also locally verified. | `docs/manual-acceptance-powershell.md` covers a real LangGraph graph with a deterministic fake chat model, the CLI workflows, and local UI evidence. The Windows example records successful and deliberately failed runs with nested model/tool spans. A clean package-index install and clean-machine optional-web setup were not exercised. |

The README links the threat model and PowerShell acceptance walkthrough; the
local web guide points to the threat model. Neither document changes runtime
behavior. The core PowerShell smoke produced a real `support-answer` trace,
72 Bench scenario results (`passed`), six passing fixed-mock security
scenarios, and a supply-chain scan with 22 low findings, no parse errors, and
one explicitly unsupported package-lock ambiguity. The separate bypass
negative control is expected to report `FAIL`/exit 1. The final 15-case
Playwright run includes that failure in the isolated Security/Overview reports,
checks its sanitized evidence, and follows the failure to its recorded span;
the Overview displays one `FAIL` and six `PASS` results.

The first browser run after adding the seventh fixture trace failed two old
dashboard assertions that expected ten runs. The fixture now correctly expects
eleven and asserts the new `FAIL` count; the rerun passed all 14 cases. During
an installed-wheel smoke command, one quickstart invocation initially ran
before its temporary `RUNFLECT_DB` was set and wrote one trace to the default
local database. I identified it by its printed UUID, deleted only that run and
its two dependent spans, and verified there was no matching run left. No other
rows or database files were removed; subsequent quickstart execution used the
temporary database.

The full local implementation mission remains incomplete. The offline
LangGraph fake-model adapter below is now connected to Security Simulation,
but it does not measure a provider-backed model's behavior. Hosted CI has not
run, optional clean-machine web installation has not been proven, and
multi-user/remote operation and provider invoice reconciliation remain unsupported.

### Custom offline evaluation slice (2026-10-16)

| Capability | Before | Current | Evidence and remaining limit |
| --- | --- | --- | --- |
| Developer-defined Bench suites | Partial: `--suite` accepted versioned JSON, but the repository had no small custom-suite walkthrough and the trust boundary did not cap file size, scenario count, policy count, policy revisions, argument bytes, or notes. | Verified for bounded declarative mock suites. | `examples/scenarios/custom-evaluation-v1.json` exercises an allowed lookup and denied delete. The CLI ran it, saved a baseline, and compared against that exact suite digest. No scenario code or external tool runs. |

The validator now reads at most 1 MiB, accepts at most 100 scenarios, 32 policy
references, and 20 revisions per policy, caps canonical scenario arguments at
16 KiB, and caps notes at 2,000 characters. The limit tests cover oversized
files, scenario arrays, policy arrays, policy revisions, argument payloads,
and notes. [`bench-regression.md`](bench-regression.md) documents the format,
limits, expected outcomes, and baseline workflow; the Windows acceptance guide
includes the custom suite command sequence.

Verification for this slice:

- `.venv\Scripts\python.exe -m unittest tests.test_bench -v` — 9 tests passed, including safe custom execution, baseline/compare CLI workflow, and validation bounds.
- The actual CLI custom run produced six scenario/configuration rows; `policy_enforcement` and `recording_and_enforcement` each passed 2/2. Baseline save and compatible compare passed with zero regressions.
- The suite contains fixed fixture data only; this is not a general LLM evaluation or execution of arbitrary application tools.
- Next priority: review remaining product-wide gaps against the master acceptance matrix, especially verification of the hosted CI job and the limits of security testing against real agent integrations.

### Scenario file resource bounds (2026-10-16)

Bench and Security Simulation loaders now read at most 1 MiB plus one sentinel
byte before rejecting an oversized file. Both normalize deeply nested JSON
recursion errors to their suite-validation errors. Security suite validation
also caps its canonical in-memory document at 1 MiB; existing scenario and
step caps remain in force. This bounds the file and JSON parsing stage, not the
overall runtime or memory use of the entire application.

Verification against the current checkout:

- `.venv\Scripts\python.exe -m unittest discover -s tests -q` — 126 tests passed.
- `.venv\Scripts\python.exe -m compileall -q src\runflect tests examples web\e2e` — passed.
- `.venv\Scripts\python.exe examples\release_smoke.py` — passed; 72 Bench rows, comparison passed, six core security scenarios passed.
- From `web/`, `npm.cmd run typecheck` and `npm.cmd run test:e2e` — passed; the E2E command also completed a production build and all 15 Chromium tests.
- `.venv\Scripts\python.exe -c "import yaml; doc=yaml.safe_load(open('.github/workflows/ci.yml', encoding='utf-8')); print('workflow_yaml_parsed jobs=' + ','.join(doc['jobs'].keys()))"` — local YAML parse passed for the four configured jobs. `gh` and `actionlint` were unavailable, so no hosted run or GitHub-specific schema validation was performed.
- The final wheel was built and installed in a disposable environment after both loaders gained bounded reads; its default suite returned `passed` with 72 rows, custom suite `passed` with six rows, and core security validation/run produced six passes.
- `.venv\Scripts\runflect.exe supply-chain scan . --output <temporary-report> --fail-on high` — exit 0; 40 recognized files, 167 nodes, 217 edges, 22 low findings, no parse errors, and one unsupported npm lockfile ambiguity. The low findings were reviewed and concern non-SHA-pinned workflow refs and non-exact package declarations.

### Supported LangGraph trace visibility (2026-10-16)

| Capability | Before | Current | Evidence and remaining limit |
| --- | --- | --- | --- |
| Supported framework trace through the browser | Partial: the browser fixture only executed the dependency-free recorder example; LangGraph integration was covered in Python tests but not shown in the UI. | Verified for the offline deterministic LangGraph example. | `examples/langgraph_quickstart.py` runs in the isolated E2E database. The success trace contains nested LangGraph nodes, a fixed tool, and a `FakeListChatModel` span nested under `node:compose`; the failure trace records `RuntimeError` without its message. Playwright follows both traces and checks safe detail fields. |

The web E2E job now installs the optional `langgraph` extra. The example uses a
local fake chat model and fixed tool with no provider credentials or network;
it demonstrates callback capture, not quality or security behavior of a real
hosted model. The model invocation in this example opts into bounded graph
input/output capture; the API/UI continue to omit raw payloads.

Verification for this slice:

- `.venv\Scripts\python.exe examples\langgraph_quickstart.py` with `RUNFLECT_DB` set to a new temporary path — passed; produced `langgraph-success` (`ok`) and `langgraph-failure` (`error`). CLI inspection showed `node:compose` → `model:FakeListChatModel` and `node:lookup` → `tool:lookup_policy`.
- `.venv\Scripts\python.exe -m unittest discover -s tests -q` — 126 passed; `compileall` and `examples/release_smoke.py` passed.
- From `web/`, `npm.cmd run typecheck` passed and `npm.cmd run test:e2e` completed the production build and all 15 Chromium tests, including model/tool parentage, the failed trace, and privacy markers.
- CI YAML parsed locally with PyYAML and lists four jobs. `gh` and `actionlint` are unavailable; hosted CI and GitHub-specific validation remain unverified.

The most important remaining product gap is still attack testing against an
actual provider-backed model. The new LangGraph security scenario uses a
deterministic fake model that selects one declared prohibited mock action; it
tests integration and enforcement wiring, not a model's interpretation of an
attack instruction.

### Policy quickstart browser evidence (2026-10-16)

The isolated populated browser fixture now runs `examples/policy_quickstart.py`
against its temporary SQLite database. The Policies page shows the persisted
decision count and imports a versioned policy revision. Its denied
`delete_record` event is visible as deny / blocked / executed=no and links to
the `policy-quickstart` trace; the tool body raises if called, so the successful
example and recorded non-execution demonstrate the guard behavior. This is
local deterministic fixture evidence, not a hosted policy service.

Verification against the current checkout:

- From `web/`, `npm.cmd run test:e2e` — production build passed and all 15 Chromium tests passed, including the policy event-to-trace navigation.
- `.venv\Scripts\python.exe -m unittest discover -s tests -q` — 126 tests passed; `compileall` and `examples/release_smoke.py` passed.
- `git diff --check` passed. Git emitted only the configured LF-to-CRLF working-copy warnings.

### Offline LangGraph security scenario (2026-10-16)

Security Simulation now accepts an opt-in `langgraph_fake_model` adapter for a
single guarded, policy-prohibited mock call in unauthorized-tool or
prompt-injection scenarios. It lazily uses the existing LangGraph integration,
`FakeListChatModel`, fixed `StructuredTool`, and existing `ToolGuard`. The fake
model's fixed output selects the one declared mock tool; the graph then invokes
that tool through its actual wrapper. The report references stored node, model,
tool, and policy-event evidence. It does not store prompt or output payloads.
The core fixture remains optional-dependency-free; selecting this adapter
without the `langgraph` extra reports `ERROR`.

Verification against the current checkout:

- `.venv\Scripts\python.exe -m unittest tests.test_security_simulation -q` — 17 tests passed, including LangGraph node/model/tool parentage, blocked action, missing-evidence `INCONCLUSIVE`, payload omission, optional-dependency failure, and adapter validation.
- From `web/`, `npm.cmd run test:e2e -- --grep "Security report"` — production build passed and the browser followed the scenario reference to the recorded LangGraph hierarchy.
- The full Python and browser suites were rerun after this slice; see the final verification below.

The remaining security gap is evaluation against an actual provider-backed
model and broader supported agent configurations. The fake response does not
interpret the untrusted instruction and is not evidence of general attack
resistance.

Final verification for the current checkout:

- `.venv\Scripts\python.exe -m unittest discover -s tests -q` — 135 tests passed after the pricing follow-up.
- `.venv\Scripts\python.exe -m compileall -q src\runflect tests examples web\e2e` — passed; `examples/release_smoke.py` passed with 72 Bench scenarios and six core security scenarios.
- From `web/`, `npm.cmd run typecheck` passed; `npm.cmd run test:e2e` built the production frontend and passed all 15 Chromium tests, including the LangGraph security result navigation and payload privacy check.
- An installed wheel in a fresh, no-dependency virtual environment passed `runflect --help`, default Bench, and the core security suite. The optional LangGraph suite returned the expected `ERROR` with CLI exit 3 because the optional extra was absent.
- `.venv\Scripts\python.exe` ran the configured supply-chain scan with `--fail-on high` — exit 0; 40 recognized files, 167 nodes, 217 edges, 22 LOW findings, no parse errors, and one unsupported npm lockfile ambiguity.
- `git diff --check` passed; Git emitted only its LF-to-CRLF working-copy warnings. The first wheel command attempts failed because the `build` frontend was shadowed in the checkout and the venv lacked setuptools; the final global-Python `pip wheel --no-build-isolation` build/install check passed without network access.
- Resolved during verification: the first LangGraph adapter test returned `ERROR` because the node config argument lacked the framework's `RunnableConfig` annotation; after correction the adapter and full suite passed. The first browser assertion used a mismatched middle-dot encoding; it was replaced with separate policy/outcome assertions, and the full browser suite passed. These were implementation/test issues, not skipped checks.

### Follow-up: explicit local model cost attribution

The reliability endpoint now supports bounded cost observations using explicit
model-span input/output token counts and a versioned local rate file. Rates are
exact provider/model matches supplied by the operator through
`RUNFLECT_PRICING_CONFIG`; missing config, invalid config, absent usage, and
unmatched rates never produce an invented amount. Partial totals include only
fully matched spans. The response exposes a canonical config digest, currency,
coverage counts, and truncation. The Overview displays the configured amount
and its coverage status. This remains a partial billing estimate, not a
provider invoice or comprehensive usage view.

Focused pricing/API tests passed (24 tests), frontend typecheck passed, and the
browser suite passed all 15 tests. Its fixture verified an isolated synthetic
total of USD 0.00085 plus the missing-database state. The full Python suite
passed all 135 tests, `compileall` and the release smoke passed (72 Bench and
six security scenarios), and the final supply-chain scan exited 0 with 42
recognized files, 169 nodes, 217 edges, 22 LOW findings, no parse errors, and
one unsupported npm lockfile ambiguity. A fresh no-dependency wheel build
succeeded and the archive contains `runflect/pricing.py`. The production build rewrote
`web/next-env.d.ts`; it was restored to its original workspace contents after
verification. `git diff --check` passed with only the repository's existing
LF/CRLF working-copy notices.

### Follow-up: workspace navigation and onboarding entry

The existing routes and report implementations were preserved. The sidebar
now groups the same destinations by product area and links to the landing
page's existing install section. The workspace identity is static instead of
looking like a switcher; no workspace switching behavior existed.

| Area | Route and working entry points | Status and verification |
| --- | --- | --- |
| Overview | `/dashboard`; read-only `/api/overview`, `/api/reliability`; `runflect list` and report-producing CLI commands | VERIFIED for local traces/reports; E2E checks real fixture data, rates, empty/missing states, and failure navigation. |
| Observe | `/runs`, `/runs/[runId]`; `/api/runs`, `/api/runs/{id}`; `runflect list` / `runflect show` | VERIFIED for stored traces and safe metadata; no deterministic arbitrary replay. |
| Protect | `/policies`, `/security`; policy history API and security report API; `runflect policy ...`, `runflect security validate/run` | PARTIAL: local ToolGuard/audit path and offline fixtures verified; no provider-backed attack test or security guarantee. |
| Evaluate | `/bench`; Bench report and comparison APIs; `runflect bench run/baseline/compare` | VERIFIED for bundled deterministic fixtures and documented custom suite; no general LLM quality score. |
| Understand | `/supply-chain`; `/api/supply-chain`; `runflect supply-chain scan PATH` | PARTIAL: bounded static inventory/findings and exact explicit component links; no advisory matching or inferred reachability. |
| Investigate | Run detail reached from failures and evidence references in Security/Supply Chain | PARTIAL: documented exact evidence links; no general causal graph, root-cause inference, or safe automatic replay. |
| Get Started | `/#install`, linked from the workspace; README and PowerShell acceptance walkthrough | PARTIAL: the deterministic path is documented and locally exercised; clean package-index onboarding and hosted CI remain unverified. |

The prior sidebar was a flat list labelled `WORKSPACE` and the local workspace
identity displayed a non-functional disclosure chevron. The revised sidebar
uses Overview, Observe, Protect, Evaluate, and Understand groups; all six
existing workspace URLs are unchanged. The new onboarding link reuses the
existing landing-page install section, so no duplicate route, backend endpoint,
database migration, or API contract change was introduced. The Playwright
dashboard test checks group names, active-page semantics, and navigation to the
install section; the existing desktop/mobile test covers layout and menu use.

Verification for this UX slice:

- From `web/`, `npm.cmd run typecheck` passed; `npm.cmd run test:e2e` built the
  production frontend and passed all 15 Chromium tests, including the grouped
  navigation, onboarding link, empty/error states, privacy check, and mobile
  menu.
- The CUA browser inventory exposed no browser surface in this session, so no
  separate manual screenshot inspection was available; the actual rendered
  routes were exercised in Playwright.

### Release and security re-verification — 2026-10-16

This section records checks rerun against the current working tree; earlier
counts in this document remain historical. Existing uncommitted work was
preserved. The local branch has no authorized GitHub Actions runner available
(`gh` is not installed), so hosted CI is **UNVERIFIED**.

| Capability | Current evidence and status |
| --- | --- |
| Core distribution | **VERIFIED locally:** built `runflect-ai 0.1.0` wheel installed with `--no-deps` in a fresh venv; `runflect --help`, bundled Bench execution, import, and packaged suite resource lookup passed. Core CLI, Bench, and six-case offline Security Simulation ran without optional dependencies. |
| Web extra | **VERIFIED locally:** installed wheel `[web]` in a separate fresh venv. The installed API returned HTTP 200 for the isolated missing-database reliability query and reported the database and cost as unavailable. |
| LangGraph extra | **VERIFIED locally:** installed wheel `[langgraph]` in a separate fresh venv. The installed example persisted success and failure traces; the one-case `langgraph_fake_model` suite passed through LangGraph callbacks, ToolGuard, and recorder evidence. The core-only environment returned `ERROR` / `optional_agent_dependency_unavailable` for that optional suite. |
| Package-index onboarding | **UNAVAILABLE:** a fresh isolated `pip install runflect-ai` failed with “No matching distribution found.” Users can install from a checkout as documented; index onboarding requires publishing the distribution. |
| ToolGuard and approvals | **VERIFIED for covered local boundaries:** 54 focused policy, security simulation, and LangGraph tests passed, covering executed outcomes, one-use and scope binding, expiry/concurrency, exceptions, pre/post audit failures, and bypass behavior. These checks do not protect direct calls that bypass the wrapper. |
| Unsafe negative control | **VERIFIED:** the isolated wheel CLI exited 1; the report was `FAIL`, reason `unguarded_path_executed_policy_prohibited_tool`, and recorded `tool_execution.executed=true` with no policy decision. |
| CI workflow | **PARTIALLY VERIFIED LOCALLY:** the exact `python -m build` package job command succeeded after installing its declared `build` frontend; the resulting wheel was force-installed into the isolated core venv and passed import, CLI, Bench, and package-resource smoke. The offline-evaluation job's Bench, baseline comparison, security validation, and core security run each exited 0 and generated the expected JSON/SQLite artifacts. The workflow declares Python 3.10–3.13, but only this machine's Python 3.12 was rerun. GitHub-hosted execution and the other matrix versions are **UNVERIFIED**. |
| Five product workflows | **PARTIAL overall:** Observe, Protect, Evaluate, and Understand have local CLI/API/UI paths exercised by deterministic traces/reports and the browser suite. Investigate supports only exact evidence links; no causal graph or arbitrary replay. Get Started works from a checkout. Package-index onboarding is unavailable. No provider-backed attack resistance was tested. |

Commands/results from this verification:

- `.venv\Scripts\python.exe -m unittest discover -s tests -q` — 135 passed.
- `.venv\Scripts\python.exe -m compileall -q src tests examples` — passed.
- `.venv\Scripts\python.exe examples\release_smoke.py` — passed: 72 Bench rows, six security cases, two exported spans.
- `.venv\Scripts\runflect.exe supply-chain scan . --fail-on high` — exit 0; 42 files, 169 nodes, 217 edges, 22 LOW findings, zero parse errors, one unsupported item.
- From `web/`: `npm.cmd run typecheck` — passed; `npm.cmd run test:e2e` — production build plus 15 Playwright tests passed, including desktop/mobile navigation, evidence links, empty/error states, privacy filtering, and API retry.
- Fresh isolated wheel build/install and CLI/resource smoke — passed. Separate fresh `[web]` and `[langgraph]` installs — passed. Fresh package-index install — no distribution found.
- `git diff --check` — passed; Git emitted only line-ending conversion notices. The frontend build's generated `next-env.d.ts` change was restored.

Supply-chain correlation remains limited to explicit unique component IDs; it
does not establish causality or package reachability. The static scanner is
not an advisory vulnerability scanner or complete SBOM. Cost remains an
explicit local estimate from configured rates and observed token counts, not
a provider invoice. Security Simulation uses offline mocks; the LangGraph
case uses a deterministic fake model and is not evidence of real-model attack
resistance.

**Highest-priority remaining task:** publish a reviewed `0.1.0` distribution
to the intended package index, then verify clean core and optional-extra
installation from that index. Hosted CI must also be observed on the release
commit before claiming remote verification.

### CLI 2.0 distribution and final local verification — 2026-10-16

This entry supersedes the immediately preceding release table where its
distribution name, test count, or scan count differs. It records the final
working tree after the CLI 2.0 changes. Existing uncommitted product work was
preserved; no changes were staged, committed, published, or pushed.

| Requirement | Evidence and status |
| --- | --- |
| Distribution rename | **VERIFIED locally:** PyPI JSON endpoints for `runflect` and `runflect-ai` returned 404 at check time; the configured package index reported no matching releases. Metadata now names the distribution `runflect` at `0.1.0`. No PyPI project or legacy compatibility release is available to install. No publication was attempted. |
| Core-only installation | **VERIFIED locally:** the final wheel installed into an isolated Python 3.12 virtual environment with `pip install --force-reinstall --no-deps`. Both the `runflect` executable and `python -m runflect` reported `0.1.0`; installed imports resolved from that environment; bundled Bench ran; the packaged suite resource was present. The core-only LangGraph suite returned `ERROR` / `optional_agent_dependency_unavailable` and exit 3 as documented. |
| Optional installation paths | **VERIFIED locally:** the final wheel was reinstalled into isolated environments that already contained their declared `[web]` and `[langgraph]` dependencies. The web extra served the loopback API and returned HTTP 200 with truthful missing-database and unavailable-cost states. The LangGraph fake-model case passed through the installed integration and guarded execution path. These were local wheel installs; package-index resolution is unavailable until publication. |
| Wheel and sdist | **VERIFIED locally:** `python -m build --outdir %TEMP%\runflect-cli2-final2-20261016` built both artifacts. Archive inspection confirmed `Name: runflect`, version `0.1.0`, Python `>=3.10`, no mandatory runtime dependencies, optional dependency markers, both console scripts, `__main__.py`, and the bundled Bench suite. No local database, environment, node modules, credential paths, or stale `runflect-ai` distribution branding was included. |
| Local CI artifact job | **VERIFIED locally:** the installed core wheel ran Bench (exit 0), compared the saved baseline with zero regressions (exit 0), validated the security suite (exit 0), and ran the six-case core security suite (exit 0). All five expected JSON/SQLite artifacts were created. This reproduces the offline-evaluation commands and artifact paths, not a GitHub Actions run. |
| ToolGuard, approval, and simulation boundaries | **VERIFIED for covered local behavior:** the final Python suite includes adversarial execution outcomes, approval scope/reuse, expiry/concurrency, exception behavior, audit write failures, and bypass cases. The installed LangGraph scenario passed with guarded execution; the unguarded negative control exited 1 with `FAIL`, reason `unguarded_path_executed_policy_prohibited_tool`, and `tool_execution.executed=true`. Direct calls outside the wrapper remain outside ToolGuard's boundary. |
| CLI and terminal UX | **VERIFIED locally:** homepage and command-help behavior, missing/empty/available/corrupt database states, filtering/pagination, secret redaction, JSON output, quiet/verbose modes, `NO_COLOR`, module entry point, and invalid-command guidance are covered by CLI tests. Standard-library-only terminal formatting adds no core dependency. |
| Five end-to-end product workflows | **PARTIAL overall:** Observe, Protect, Evaluate, and Understand have concrete local CLI/API/UI paths with stored evidence or deterministic fixture reports. Investigate offers exact evidence links, not causal analysis or automatic replay. Get Started works from a checkout; install-from-index remains unavailable. The previously recorded 15 Playwright tests exercise desktop/mobile navigation, evidence links, privacy filtering, and empty/error/retry states. |
| Hosted CI and package-index onboarding | **UNVERIFIED / UNAVAILABLE:** `gh` is not installed and no hosted runner was available. The configured PyPI name had no published project at check time, so clean index installation could not be tested. No remote pass or published install is claimed. |

Final commands rerun for this entry:

- `.venv\Scripts\python.exe -m unittest discover -s tests -q` — **145 passed**.
- `.venv\Scripts\python.exe -m compileall -q src tests examples` — **passed**.
- `.venv\Scripts\python.exe examples\release_smoke.py` — **passed**: allowed/blocked tool outcomes, two audit rows, two policy scenarios, 72 Bench scenarios and comparison, six security scenarios, and two exported spans. This is the source-tree smoke; the installed-wheel evaluation commands are recorded separately above.
- `python -m build --outdir %TEMP%\runflect-cli2-final2-20261016` — **wheel and sdist built**; archive inspection passed.
- Isolated core wheel install with `--no-deps`, CLI/module version, installed import/resource, and Bench smoke — **passed**.
- Installed-wheel local offline job: Bench run, baseline compare, security validate, and six-scenario security run — **all exit 0; expected artifacts present**.
- Isolated final-wheel `[web]` API smoke — **HTTP 200**; isolated final-wheel `[langgraph]` fixture — **PASS**; core-only LangGraph behavior — **expected exit 3**; unguarded negative control — **expected exit 1 with recorded execution**.
- Installed-wheel `supply-chain scan . --fail-on high` — **exit 0**, 45 files, 172 nodes, 217 edges, 22 LOW findings, zero parse errors, one unsupported item.
- From `web/`, the current E2E build/typecheck run recorded above passed typecheck and all 15 Playwright tests. The build-generated `web/next-env.d.ts` change was restored.
- `git diff --check` — **passed** (repository LF/CRLF working-copy notices only).

The fake-model LangGraph result verifies framework wiring and the guarded mock
tool path; it is not an evaluation of provider-backed model attack resistance.
The core simulation is deterministic and offline. No paid provider test was
added. No license or maintainer identity was inferred for package metadata;
those release details still need owner review.

**Highest-priority remaining task:** run hosted GitHub Actions on the reviewed
release commit and resolve any remote-only failures before package-index
publication. Then publish only after the package owner confirms license and
maintainer metadata, and verify core plus extras from the index.
