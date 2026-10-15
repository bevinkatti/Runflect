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
