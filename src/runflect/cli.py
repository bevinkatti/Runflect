"""Command-line inspection for local Runflect traces."""

from __future__ import annotations

import argparse
import json
import subprocess
import sqlite3
import statistics
import sys
from pathlib import Path
from importlib.resources import files

from .recorder import default_db_path
from . import storage
from .policy_files import PolicyFileError, PolicyStore, evaluate_scenarios, read_policy_file, read_scenarios, validate_file
from .bench.runner import BenchInfrastructureError, run_benchmark
from .bench.report import serialize_report
from .bench.schema import BenchSuiteError, load_suite
from .supply_chain import ScanError, scan_repository, write_report


def _connect(path: str | None):
    db = Path(path).expanduser() if path else default_db_path()
    if not db.exists():
        raise FileNotFoundError(f"No trace database found at {db}. Run an instrumented workflow first.")
    return db


def _list(args: argparse.Namespace) -> int:
    db = _connect(args.db)
    with storage.connection(db) as connection:
        rows = connection.execute(
            "SELECT run_id,name,started_at,status FROM runs ORDER BY started_at DESC LIMIT ?",
            (args.limit,),
        ).fetchall()
    if not rows:
        print(f"No runs recorded in {db}")
        return 0
    for row in rows:
        print(f"{row['run_id']}  {row['status']:<7} {row['started_at']}  {row['name']}")
    return 0


def _show(args: argparse.Namespace) -> int:
    db = _connect(args.db)
    with storage.connection(db) as connection:
        run_row = connection.execute("SELECT * FROM runs WHERE run_id=?", (args.run_id,)).fetchone()
        if run_row is None:
            print(f"Run not found: {args.run_id}", file=sys.stderr)
            return 2
        spans = connection.execute(
            "SELECT * FROM spans WHERE run_id=? ORDER BY started_at,span_id", (args.run_id,)
        ).fetchall()
        policy_events = connection.execute(
            """SELECT tool_name,decision,reason_code,policy_id,approval_requested,
               approval_supplied,executed,outcome,error_type FROM policy_events
               WHERE run_id=? ORDER BY created_at,event_id""",
            (args.run_id,),
        ).fetchall()
    print(f"Run {run_row['run_id']}  {run_row['status']}  {run_row['name']}")
    print(f"Started: {run_row['started_at']}  Ended: {run_row['ended_at'] or 'in progress'}")
    by_id = {item["span_id"]: item for item in spans}
    for span in spans:
        depth = 0
        parent_id = span["parent_span_id"]
        while parent_id and parent_id in by_id:
            depth += 1
            parent_id = by_id[parent_id]["parent_span_id"]
        duration = f"{span['duration_ms']:.1f} ms" if span["duration_ms"] is not None else "running"
        print(f"{'  ' * depth}- {span['name']} [{span['status']}, {duration}] ({span['span_id']})")
        for label, field in (("input", "input_json"), ("output", "output_json")):
            if span[field] is not None:
                print(f"{'  ' * (depth + 1)}{label}: {json.dumps(json.loads(span[field]), ensure_ascii=False)}")
        if span["error_type"]:
            detail = span["error_type"]
            if span["error_message"] is not None:
                detail += f": {span['error_message']}"
            print(f"{'  ' * (depth + 1)}error: {detail}")
        if span["attributes_json"]:
            attributes = json.loads(span["attributes_json"])
            print(f"{'  ' * (depth + 1)}attributes: {json.dumps(attributes, ensure_ascii=False, sort_keys=True)}")
    if policy_events:
        print("Policy decisions:")
        for event in policy_events:
            executed = "yes" if event["executed"] == 1 else "no" if event["executed"] == 0 else "pending"
            policy = f" policy={event['policy_id']}" if event["policy_id"] else ""
            approval = (
                f" approval_requested={bool(event['approval_requested'])}"
                f" approval_supplied={bool(event['approval_supplied'])}"
            )
            error = f" error={event['error_type']}" if event["error_type"] else ""
            print(
                f"- {event['tool_name']}: {event['decision']} ({event['reason_code']})"
                f" outcome={event['outcome']} executed={executed}{policy}{approval}{error}"
            )
    return 0


def _policy_db_path(path: str | None) -> Path:
    return Path(path).expanduser() if path else default_db_path()


def _emit(value, as_json: bool) -> None:
    if as_json:
        print(json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")))
    else:
        print(json.dumps(value, ensure_ascii=True, indent=2, sort_keys=True))


def _policy_validate(args: argparse.Namespace) -> int:
    result = validate_file(args.file)
    _emit(result, args.json)
    return 0


def _policy_import(args: argparse.Namespace) -> int:
    result = PolicyStore(_policy_db_path(args.db)).import_file(args.file)
    _emit(result, args.json)
    return 0


def _policy_history(args: argparse.Namespace) -> int:
    result = PolicyStore(_policy_db_path(args.db)).history(args.policy_id)
    _emit(result, args.json)
    return 0


def _policy_activate(args: argparse.Namespace) -> int:
    result = PolicyStore(_policy_db_path(args.db)).activate(args.policy_id, args.version)
    _emit(result, args.json)
    return 0


def _policy_evaluate(args: argparse.Namespace) -> int:
    store = PolicyStore(_policy_db_path(args.db))
    policy = store.load_revision(args.policy_id, args.version)
    scenarios = read_scenarios(args.scenarios)
    report = evaluate_scenarios(policy, scenarios)
    metadata = store.record_evaluation(args.policy_id, args.version, report)
    _emit({**metadata, **report}, args.json)
    return 0 if report["passed"] else 1


def _bench_run(args: argparse.Namespace) -> int:
    suite_path = args.suite or str(files("runflect.bench").joinpath("suites/v0_1.json"))
    suite = load_suite(suite_path)
    if args.process_runs > 1 and not args._single_process:
        reports = []
        command = [sys.executable, "-m", "runflect.cli", "bench", "run", "--suite", suite_path, "--json", "--_single-process"]
        if args.repetitions is not None:
            command.extend(["--repetitions", str(args.repetitions)])
        if args.warmup is not None:
            command.extend(["--warmup", str(args.warmup)])
        for _ in range(args.process_runs):
            child = subprocess.run(command, capture_output=True, text=True, check=False)
            if child.returncode not in (0, 1):
                raise BenchInfrastructureError("a fresh-process benchmark run failed")
            try:
                reports.append(json.loads(child.stdout))
            except json.JSONDecodeError as error:
                raise BenchInfrastructureError("a fresh-process benchmark returned invalid JSON") from error
        report = dict(reports[0])
        report["process_runs"] = reports
        modes = ("baseline", "policy_enforcement", "recording_and_enforcement")
        series = {
            mode: [item["performance"]["statistics"][mode] for item in reports]
            for mode in modes
        }
        for component in (
            "policy_decision_only", "policy_audit_insert_only", "run_and_span_persistence_only"
        ):
            series[component] = [
                item["performance"]["component_statistics"][component] for item in reports
            ]
        variability = {}
        for label, samples in series.items():
            run_medians = [sample["median_ms"] for sample in samples]
            center = statistics.median(run_medians)
            variability[label] = {
                "run_medians_ms": run_medians,
                "sample_counts": [sample["sample_count"] for sample in samples],
                "median_of_run_medians_ms": center,
                "median_absolute_deviation_ms": statistics.median(
                    abs(value - center) for value in run_medians
                ),
            }
        report["between_run_variability"] = {
            "method": "median absolute deviation (MAD)",
            "scope": "MAD of each fresh process's within-process latency median, in milliseconds",
            "process_count": len(reports),
            "measurements": variability,
        }
        report["enforcement_passed"] = all(item["enforcement_passed"] for item in reports)
        report["status"] = "passed" if report["enforcement_passed"] else "scenario_failures"
    else:
        report = run_benchmark(suite, repetitions=args.repetitions, warmup=args.warmup)
    serialized = serialize_report(report, pretty=True)
    if args.output:
        try:
            Path(args.output).expanduser().write_text(serialized + "\n", encoding="utf-8")
        except OSError as error:
            raise BenchInfrastructureError("could not write benchmark report") from error
    if args.json:
        print(serialize_report(report))
    else:
        print(f"Runflect Bench {report['benchmark_version']} | {suite.suite_id} {suite.suite_version}")
        for mode, metrics in report["metrics"].items():
            rate = metrics["scenario_pass_rate"]["value"]
            print(f"{mode}: {metrics['scenario_pass_rate']['numerator']}/{metrics['scenario_count']} scenarios passed ({rate:.1%})")
        p = report["performance"]
        print(f"latency median (ms): baseline={p['statistics']['baseline']['median_ms']:.4f}, "
              f"policy={p['statistics']['policy_enforcement']['median_ms']:.4f}, "
              f"recorded={p['statistics']['recording_and_enforcement']['median_ms']:.4f}")
        if "between_run_variability" in report:
            variability = report["between_run_variability"]["measurements"]
            print("fresh processes: " + str(report["between_run_variability"]["process_count"]) +
                  "; median absolute deviation (ms): " +
                  ", ".join(f"{name}={values['median_absolute_deviation_ms']:.4f}"
                             for name, values in variability.items()))
        if args.output:
            print(f"JSON report: {Path(args.output).expanduser()}")
    enforced_results = [row for row in report["scenario_results"] if row["configuration"] != "baseline"]
    passed = report["enforcement_passed"] if args.process_runs > 1 else all(
        row["scenario_passed"] for row in enforced_results
    )
    return 0 if passed else 1


def _supply_chain_scan(args: argparse.Namespace) -> int:
    try:
        report = scan_repository(args.repository)
        if args.output:
            write_report(report, args.output)
    except ScanError as error:
        print(f"supply-chain scan failed: {error}", file=sys.stderr)
        return 2
    except OSError:
        print("supply-chain report could not be read or written", file=sys.stderr)
        return 3

    if args.json:
        print(json.dumps(report, ensure_ascii=False, sort_keys=True))
    else:
        summary = report["summary"]
        print(f"Runflect Supply Chain {report['scanner_version']} | {report['repository']['name']}")
        print(f"files={summary['files_examined']} nodes={summary['node_count']} edges={summary['edge_count']} findings={summary['finding_count']}")
        for finding in report["findings"]:
            location = finding["location"]
            line = f":{location['line']}" if location["line"] else ""
            print(f"{finding['severity'].upper():8} {finding['rule_id']} {location['path']}{line}: {finding['title']}")
        if args.output:
            print("Full report written.")
        if report["coverage"]["parse_errors"] or report["coverage"]["unsupported"]:
            print(f"coverage: {len(report['coverage']['parse_errors'])} parse errors, {len(report['coverage']['unsupported'])} unsupported items")

    ranks = {"none": 99, "info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    minimum = ranks[args.fail_on]
    return 1 if any(ranks[finding["severity"]] >= minimum for finding in report["findings"]) else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="runflect", description="Inspect locally recorded agent executions")
    parser.add_argument("--db", help="SQLite database path (defaults to ~/.runflect/traces.sqlite3)")
    subparsers = parser.add_subparsers(dest="command", required=True)
    list_parser = subparsers.add_parser("list", help="List recorded runs")
    list_parser.add_argument("--db", default=argparse.SUPPRESS, help="SQLite database path")
    list_parser.add_argument("--limit", type=int, default=20)
    list_parser.set_defaults(handler=_list)
    show_parser = subparsers.add_parser("show", help="Inspect a run and its nested spans")
    show_parser.add_argument("--db", default=argparse.SUPPRESS, help="SQLite database path")
    show_parser.add_argument("run_id")
    show_parser.set_defaults(handler=_show)
    policy_parser = subparsers.add_parser("policy", help="Validate and manage policy revisions and scenario evaluations")
    policy_subparsers = policy_parser.add_subparsers(dest="policy_command", required=True)
    validate_parser = policy_subparsers.add_parser("validate", help="Validate a strict JSON policy file without importing it")
    validate_parser.add_argument("file")
    validate_parser.add_argument("--json", action="store_true", help="Emit compact machine-readable JSON")
    validate_parser.set_defaults(handler=_policy_validate)
    import_parser = policy_subparsers.add_parser("import", help="Import an immutable policy revision; this does not activate it")
    import_parser.add_argument("file")
    import_parser.add_argument("--db", default=argparse.SUPPRESS, help="SQLite database path")
    import_parser.add_argument("--json", action="store_true", help="Emit compact machine-readable JSON")
    import_parser.set_defaults(handler=_policy_import)
    history_parser = policy_subparsers.add_parser("history", help="Show verified revisions and explicit active version")
    history_parser.add_argument("policy_id")
    history_parser.add_argument("--db", default=argparse.SUPPRESS, help="SQLite database path")
    history_parser.add_argument("--json", action="store_true", help="Emit compact machine-readable JSON")
    history_parser.set_defaults(handler=_policy_history)
    activate_parser = policy_subparsers.add_parser("activate", help="Explicitly select an imported policy revision")
    activate_parser.add_argument("policy_id")
    activate_parser.add_argument("version")
    activate_parser.add_argument("--db", default=argparse.SUPPRESS, help="SQLite database path")
    activate_parser.add_argument("--json", action="store_true", help="Emit compact machine-readable JSON")
    activate_parser.set_defaults(handler=_policy_activate)
    evaluate_parser = policy_subparsers.add_parser("evaluate", help="Run offline scenarios against an imported exact revision")
    evaluate_parser.add_argument("policy_id")
    evaluate_parser.add_argument("version")
    evaluate_parser.add_argument("--scenarios", required=True, help="JSON scenario array")
    evaluate_parser.add_argument("--db", default=argparse.SUPPRESS, help="SQLite database path")
    evaluate_parser.add_argument("--json", action="store_true", help="Emit compact machine-readable JSON")
    evaluate_parser.set_defaults(handler=_policy_evaluate)
    bench_parser = subparsers.add_parser("bench", help="Run the local deterministic Runflect Bench suite")
    bench_subparsers = bench_parser.add_subparsers(dest="bench_command", required=True)
    bench_run_parser = bench_subparsers.add_parser("run", help="Compare baseline, policy, and recorded execution")
    bench_run_parser.add_argument("--suite", help="Versioned JSON suite path; defaults to the bundled v0.1 suite")
    bench_run_parser.add_argument("--output", help="Write the complete JSON report to this path")
    bench_run_parser.add_argument("--json", action="store_true", help="Emit the complete compact report to stdout")
    bench_run_parser.add_argument("--repetitions", type=int, help="Override performance sample count")
    bench_run_parser.add_argument("--warmup", type=int, help="Override performance warm-up count")
    bench_run_parser.add_argument("--process-runs", type=int, default=1,
                                  help="Run the suite in this many fresh processes and retain each report (1 by default)")
    bench_run_parser.add_argument("--_single-process", action="store_true", help=argparse.SUPPRESS)
    bench_run_parser.set_defaults(handler=_bench_run)
    supply_chain_parser = subparsers.add_parser("supply-chain", help="Inventory a repository and report explainable local findings")
    supply_chain_subparsers = supply_chain_parser.add_subparsers(dest="supply_chain_command", required=True)
    scan_parser = supply_chain_subparsers.add_parser("scan", help="Scan one explicit repository path without network access")
    scan_parser.add_argument("repository", help="Repository directory to inspect")
    scan_parser.add_argument("--output", help="Write a runflect-supply-chain-report/v1 JSON report")
    scan_parser.add_argument("--json", action="store_true", help="Write the complete report as JSON to stdout")
    scan_parser.add_argument("--fail-on", choices=("none", "low", "medium", "high", "critical"), default="none",
                             help="Exit 1 when a finding at or above this severity exists; default: none")
    scan_parser.set_defaults(handler=_supply_chain_scan)
    args = parser.parse_args(argv)
    if getattr(args, "limit", 1) < 1:
        parser.error("--limit must be at least 1")
    if getattr(args, "process_runs", 1) < 1 or getattr(args, "process_runs", 1) > 20:
        parser.error("--process-runs must be between 1 and 20")
    try:
        return args.handler(args)
    except BenchSuiteError as error:
        print(json.dumps({"error": "invalid_configuration", "message": str(error)}, ensure_ascii=True), file=sys.stderr)
        return 2
    except BenchInfrastructureError as error:
        print(json.dumps({"error": "benchmark_infrastructure_failure", "message": str(error)}, ensure_ascii=True), file=sys.stderr)
        return 3
    except ScanError:
        print("supply-chain scan failed", file=sys.stderr)
        return 2
    except (FileNotFoundError, OSError, PolicyFileError, sqlite3.Error) as error:
        if getattr(args, "json", False):
            print(json.dumps({"error": type(error).__name__, "message": str(error)}, ensure_ascii=False), file=sys.stderr)
        else:
            print(str(error), file=sys.stderr)
        return 2 if isinstance(error, (PolicyFileError, FileNotFoundError)) else 1


if __name__ == "__main__":
    raise SystemExit(main())
