# Release readiness checklist

Run this checklist before preparing a Runflect release. It validates a local
artifact; it does not publish to PyPI or another package index.

## Supported configurations

The package declares Python `>=3.10`. CI currently validates Python 3.10–3.13.
The distribution is `runflect`; the import package and console command are also
`runflect`. The core package has no runtime dependencies. Install only the
features needed:

These package-index commands apply after a release is published. PyPI returned
HTTP 404 for both `runflect` and the former project name `runflect-ai` when
checked on 2026-10-16. Until publication, install from a checkout using the
editable commands in the README. Local wheel installation is verified below.

```sh
python -m pip install runflect
python -m pip install "runflect[langgraph]"
python -m pip install "runflect[opentelemetry]"
python -m pip install "runflect[langgraph,opentelemetry]"
python -m pip install "runflect[supply-chain]"
```

The release smoke example needs both extras. Core recording, policy enforcement,
CLI inspection, policy-file operations, and Bench need neither extra. LangGraph
graph adapters need the `langgraph` extra. OpenTelemetry export needs the
`opentelemetry` extra and a caller-configured `SpanExporter`.

## Local validation

From a clean checkout, build and install the wheel in a disposable environment,
then run its CLI and bundled benchmark suite:

```sh
python -m pip install build
python -m build
python -m venv .release-venv
# Activate .release-venv using the command for your shell.
python -m pip install dist/runflect-*.whl
python -c "import runflect, runflect.policy"
runflect --help
runflect bench run --json --repetitions 1 --warmup 0
python -m pip install "dist/runflect-0.1.0-py3-none-any.whl[langgraph,opentelemetry]"
python examples/release_smoke.py
runflect supply-chain scan . --fail-on high
```

Run the full test suite with both extras available, since the integration test
modules exercise the real optional SDKs:

```sh
python -m pip install ".[langgraph,opentelemetry,supply-chain]"
python -m unittest discover -s tests -v
python -m compileall -q src/runflect tests examples
runflect supply-chain scan . --fail-on high
```

Before release, check that the project version, wheel metadata, README install
instructions, docs, changelog/release notes, and CLI output agree. Inspect the
built wheel for `runflect` modules and `bench/suites/v0_1.json`. Review the
release diff and run CI on the release commit.

The GitHub Actions `offline-evaluation` job runs the bundled Bench suite against
`.github/fixtures/bench-v0_1-baseline.json`, fails on scenario regressions, runs
the fixed offline Security Simulation suite, and retains the reports and
synthetic evidence SQLite database as workflow artifacts. The checked-in
baseline is tied to the suite digest; review and intentionally update it when
suite semantics change.

## Guarantee boundaries

- Policy enforcement applies only when an execution goes through a `ToolGuard`
  wrapper. A caller can still bypass the wrapper by invoking the underlying
  function directly.
- A failed or missing pre-execution audit row blocks a guarded tool. A failed
  post-execution audit or trace write cannot undo a tool side effect; successful
  tool results are withheld and Runflect does not retry execution automatically.
- Approval grants are one-use within the in-process authority and bind to a
  policy revision, tool, and canonical argument digest. They are not a durable
  or distributed approval ledger.
- SQLite is local persistence, not encryption or tamper-proof storage. Its
  concurrency guarantees are for the documented local, one-host use.
- OpenTelemetry export is explicit and uses a caller-supplied exporter. Export
  de-duplication is process-local; failed or partial exports are not committed
  as successful, and retries are caller-controlled. Inputs, outputs, policy
  data, and approval grants are not exported.
- Redaction is key-based and cannot reliably recognize secrets embedded in
  arbitrary string values. Payload capture is explicit per span and limited to
  64 KiB per input/output; oversized or non-JSON-safe values are omitted.
  Exception messages are omitted unless explicitly enabled and then capped at
  4,096 characters. Avoid recording sensitive payloads or provide
  application-level sanitization.
