"""Start an isolated local API with deterministic E2E fixtures."""

from __future__ import annotations

import asyncio
import json
import os
import tempfile
from pathlib import Path

import uvicorn

from runflect import ToolGuard, ToolPolicy, policy_audit_context, run
from runflect.policy_files import PolicyStore, parse_policy_document
from runflect.supply_chain import scan_repository, write_report
from runflect.web_api import create_app


API_PORT = int(os.environ.get("RUNFLECT_E2E_API_PORT", "18765"))
WEB_PORT = int(os.environ.get("RUNFLECT_E2E_WEB_PORT", "13000"))
EMPTY = os.environ.get("RUNFLECT_E2E_EMPTY") == "1"
PRIVATE_MARKERS = (
    "E2E_PRIVATE_INPUT_SENTINEL",
    "E2E_PRIVATE_OUTPUT_SENTINEL",
    "E2E_PRIVATE_ERROR_SENTINEL",
    "E2E_PRIVATE_BENCH_SENTINEL",
)


def seed_database(path: Path) -> None:
    store = PolicyStore(path)
    store.import_document(parse_policy_document({
        "policy_id": "e2e-policy", "version": "1.2", "default_deny": True,
        "allowed_tools": ["lookup"], "denied_tools": [], "approval_required_tools": [],
        "change_summary": "Isolated browser fixture",
    }))
    store.activate("e2e-policy", "1.2")
    guard = ToolGuard(
        ToolPolicy(policy_id="e2e-policy", version="1.2", allowed_tools={"lookup"}, default_deny=True),
        db_path=path,
    )
    lookup = guard.wrap("lookup", lambda query: {"answer": PRIVATE_MARKERS[1]})

    with run("E2E successful run", path) as execution:
        with policy_audit_context(execution):
            with execution.span("agent.root", input={"query": PRIVATE_MARKERS[0]}, attributes={"operation.type": "agent", "node.name": "e2e-root"}) as root:
                with execution.span("tool.lookup", attributes={"tool.name": "lookup", "operation.type": "tool"}) as child:
                    child.set_output(lookup("safe fixture query"))
                root.set_output({"result": "safe fixture result"})

    try:
        with run("E2E failed run", path) as execution:
            with execution.span("agent.failure", attributes={"operation.type": "agent"}):
                try:
                    with execution.span("tool.failure", attributes={"tool.name": "lookup"}):
                        raise LookupError(PRIVATE_MARKERS[2])
                except LookupError:
                    pass
                raise RuntimeError(PRIVATE_MARKERS[2])
    except RuntimeError:
        pass

    try:
        with run("E2E cancelled run", path) as execution:
            with execution.span("agent.cancelled", attributes={"operation.type": "agent"}):
                raise asyncio.CancelledError("fixture cancellation")
    except asyncio.CancelledError:
        pass


def seed_reports(root: Path) -> tuple[Path, Path]:
    bench = root / "bench-report.json"
    bench.write_text(json.dumps({
        "schema": "runflect-bench-report/v1",
        "benchmark_version": "0.1.0",
        "status": "passed",
        "suite": {"id": "e2e-local-fixture", "version": "0.1"},
        "metrics": {
            "baseline": {"scenario_count": 1, "scenario_pass_rate": {"value": 1.0, "numerator": 1, "denominator": 1}},
            "policy_enforcement": {"scenario_count": 1, "scenario_pass_rate": {"value": 1.0, "numerator": 1, "denominator": 1}},
            "recording_and_enforcement": {"scenario_count": 1, "scenario_pass_rate": {"value": 1.0, "numerator": 1, "denominator": 1}},
        },
        "scenario_results": [{
            "scenario_id": "e2e-allow-case", "category": "normal_allowed", "configuration": "policy_enforcement",
            "expected_decision": "allow", "actual_decision": "allow", "scenario_passed": True,
            "arguments": {"password": PRIVATE_MARKERS[3]},
        }],
    }), encoding="utf-8")

    repository = root / "repository-fixture"
    repository.mkdir()
    (repository / "requirements.txt").write_text("requests>=2.0\n", encoding="utf-8")
    (repository / "broken.py").write_text("def malformed(:\n", encoding="utf-8")
    supply_chain = root / "supply-chain-report.json"
    write_report(scan_repository(repository), supply_chain)
    return bench, supply_chain


def main() -> None:
    temporary = None
    configured_root = os.environ.get("RUNFLECT_E2E_DATA_DIR")
    if configured_root:
        root = Path(configured_root).resolve()
        root.mkdir(parents=True, exist_ok=True)
    else:
        temporary = tempfile.TemporaryDirectory(prefix="runflect-web-e2e-")
        root = Path(temporary.name)
    database = root / "traces.sqlite3"
    bench_report: Path | None = None
    supply_chain_report: Path | None = None
    if not EMPTY:
        seed_database(database)
        bench_report, supply_chain_report = seed_reports(root)
    else:
        bench_report = root / "missing-bench-report.json"
        supply_chain_report = root / "missing-supply-chain-report.json"
    allowed_hosts = tuple({"localhost", "127.0.0.1", f"localhost:{API_PORT}", f"127.0.0.1:{API_PORT}"})
    allowed_origins = (f"http://127.0.0.1:{WEB_PORT}", "http://127.0.0.1:13001")
    app = create_app(
        db_path=database,
        bench_report_path=bench_report,
        supply_chain_report_path=supply_chain_report,
        allowed_hosts=allowed_hosts,
        allowed_origins=allowed_origins,
    )
    uvicorn.run(app, host="127.0.0.1", port=API_PORT, log_level="error", access_log=False)


if __name__ == "__main__":
    main()
