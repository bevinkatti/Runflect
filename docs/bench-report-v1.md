# Runflect Bench report schema v1

The JSON report uses `schema: "runflect-bench-report/v1"`. Consumers should branch on this value. A breaking rename, removal, or semantic change to a required field needs a new schema identifier. New optional fields may be added within v1.

## Top-level fields

| Field | Meaning |
| --- | --- |
| `schema` | Stable report schema identifier. |
| `benchmark_version` | Runflect Bench implementation version. |
| `status` | `passed` when all policy and recorded scenario rows pass; otherwise `scenario_failures`. Baseline violations are comparison results. |
| `enforcement_passed` | Boolean result for the two enforced configurations. |
| `suite` | Suite ID/version, SHA-256 digest, portable source filename, and ordered scenario IDs. |
| `run` | Run UUID, UTC timestamp, `random_seed` (`null` because the suite is deterministic), and runtime versions. |
| `configurations` | Labels plus the components included/excluded from each comparison. |
| `policies` | Policy references and revision identities, digests, and validation status. Invalid configurations have `digest: null` and a `config_digest` for the rejected source. |
| `scenario_results` | One row per scenario and configuration. Contains expected/reference/actual decisions, fixture execution counts and outcomes, classifications, task completion, trace completeness, policy revision, and latency in milliseconds. Arguments and fixture outputs are omitted. |
| `metrics` | Per-configuration metric objects. Each rate has `numerator`, `denominator`, and `value`; an empty denominator has `value: null`. |
| `performance` | Timed scenario, warm-up and repetition counts, clock name, setup inclusion flag, statistics per configuration, raw `samples_ms`, median/p95, optional component timing scopes, and median overhead deltas/ratios. p95 is `null` below 20 samples; above that it is the nearest-rank sample quantile and remains host- and workload-specific. Component timings isolate policy evaluation, a policy-event insert, and a Run plus Span persistence sequence; they exclude tool execution. |
| `measurement_limitations` | Run-specific interpretation limits and benchmark boundaries. |

Optional `process_runs` contains complete v1 reports from fresh CLI processes when `runflect bench run --process-runs N` is used. Each report retains scenario outcomes, runtime metadata, sample counts, and raw timing samples. In this mode, the top-level `run`, `metrics`, and `performance` retain the first process's values; use `process_runs` to inspect every run. Optional `between_run_variability` gives the median absolute deviation (MAD) of each process's within-process latency median, plus its per-process medians and sample counts. MAD is reported in milliseconds; it summarizes observed run spread and is not a confidence interval. A single-process run omits these two optional fields.

Scenario row `failure_classifications` values identify decision mismatches, execution mismatches, tool outcome mismatches, expected or unexpected tool failures, incomplete traces, revision mismatches, and sensitive-data leaks. A row can pass while describing an expected controlled tool failure; `expected_tool_failure` is then explanatory classification, not a scenario failure.

Reports are reproducible records, not signed attestations. The suite file matching `suite.digest` is needed to replay the exact inputs. Timing fields are host-specific and are not pass/fail thresholds.
