# Bench baselines and regression comparisons

Runflect Bench can compare a current `runflect-bench-report/v1` result with a
saved baseline. It uses the existing deterministic fixture runner and does not
execute arbitrary code from reports or suites.

```powershell
New-Item -ItemType Directory -Force .runflect | Out-Null
runflect bench run --output .runflect/bench-report.json
runflect bench baseline save --report .runflect/bench-report.json --output .runflect/bench-baseline.json --label main
runflect bench compare --baseline .runflect/bench-baseline.json --current .runflect/bench-report.json --output .runflect/bench-comparison.json
```

Baselines use `runflect-bench-baseline/v1`. They contain a validated suite
identity, per-scenario pass outcomes by configuration, optional timing summary,
the source report digest, and source run reference when present. Raw report
payloads are not copied. The comparison output uses
`runflect-bench-comparison/v1` and records thresholds, changed scenario IDs,
pass-rate changes, optional timing results, and limitations.

Comparisons require an exact match for benchmark version, suite ID and version,
suite digest, and ordered scenario IDs. A new or reordered suite therefore
requires a new baseline. A regression is a scenario that passed in the baseline
and fails in the current report; an improvement is the reverse. The
`--max-regressions` threshold counts individual changed configuration/scenario
pairs. `--max-pass-rate-drop` is a fraction between 0 and 1. The optional
`--max-p95-regression-percent` accepts 0 to 1000 percent and is evaluated only
when both reports have at least 20 valid samples in each measured configuration.
If a requested timing gate cannot be evaluated, the result is inconclusive.
Local p95 values are host-specific observations and are not a statistical
significance test.

## Custom offline suites

`runflect bench run --suite PATH` accepts a strict
`runflect-bench-suite/v1` JSON document. Suite fields declare policy documents,
stable scenario IDs, fixed mock-tool names, expected policy decisions and
execution outcomes, plus one permitted synchronous scenario for timing.
Scenario content is data only: the runner does not import Python, execute shell,
make network calls, or call a model. Its tool implementations remain the
bundled deterministic fixtures; custom suites do not evaluate arbitrary
application code or semantic model quality.

The validator caps a suite file at 1 MiB, scenarios at 100, policy references
at 32, revisions per policy at 20, encoded arguments per scenario at 16 KiB,
and notes at 2,000 characters. Attempts are capped at 10 per scenario;
performance warmup and repetition counts have separate schema limits. Unknown
fields, duplicate JSON keys/IDs, unsupported versions, malformed policies,
incompatible performance cases, and oversized content are rejected.

The checked-in [`custom-evaluation-v1.json`](../examples/scenarios/custom-evaluation-v1.json)
shows one allowed lookup and one denied delete using only the fixed fixture
behavior. Run and compare it like any other versioned suite:

```powershell
$customDir = Join-Path $env:TEMP ("runflect-custom-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $customDir | Out-Null
$customReport = Join-Path $customDir "report.json"
$customBaseline = Join-Path $customDir "baseline.json"
$customComparison = Join-Path $customDir "comparison.json"
runflect bench run --suite examples/scenarios/custom-evaluation-v1.json `
  --output $customReport --repetitions 1 --warmup 0
runflect bench baseline save --report $customReport --output $customBaseline --label custom-v1
runflect bench compare --baseline $customBaseline --current $customReport `
  --output $customComparison
```

The example run produces six scenario/configuration rows and a passing report.
The suite digest and ordered scenario IDs become part of its baseline
compatibility identity; edits require a new baseline.

CLI exit codes are 0 for a passed comparison, 1 for a threshold failure, 2 for
invalid, missing, or incompatible report input, 3 for artifact I/O errors, and
4 for an inconclusive timing check. The baseline-save command uses 0 on success,
2 for malformed input and 3 for I/O failure. Reports are written atomically;
the baseline and comparison are local artifacts and are not stored in SQLite.

To display a persisted comparison in the local Bench page, set
`RUNFLECT_BENCH_COMPARISON` to the report path before starting the API. The
read-only endpoint `/api/bench-comparison` validates the version and exposes
only bounded IDs, outcomes, rates, thresholds, and fixed explanatory limits.
The UI does not start comparisons and does not join Bench run IDs to recorder
traces. A Bench report's run identifier is not evidence that a matching trace
exists.

The GitHub Actions workflow also runs the bundled suite against the checked-in
`.github/fixtures/bench-v0_1-baseline.json`, applies a zero-regression gate,
runs the offline Security Simulation suite, and uploads the reports (plus its
isolated synthetic SQLite evidence database) as artifacts. The baseline fixture
is pinned to the bundled suite digest. When intentionally changing the suite's
semantics, review the expected outcomes and regenerate the fixture from a
verified report with `runflect bench baseline save`; do not update it merely to
make a failing comparison green.

This feature measures the bundled deterministic cases only. It does not
evaluate general agent quality, provider costs, model latency, or arbitrary
application behavior, and it does not claim comprehensive security coverage.
