"""Command-line inspection for local Runflect traces."""

from __future__ import annotations

import argparse
import contextlib
import difflib
from contextlib import closing
import json
import os
import subprocess
import sqlite3
import statistics
import sys
import re
import traceback
from pathlib import Path
from importlib.resources import files
from importlib.metadata import PackageNotFoundError, metadata

from . import __version__
from .recorder import default_db_path
from .terminal import color_enabled, paint, table, terminal_width, wrap
from . import storage
from .policy_files import PolicyFileError, PolicyStore, evaluate_scenarios, read_policy_file, read_scenarios, validate_file
from .bench.runner import BenchInfrastructureError, run_benchmark
from .bench.report import serialize_report
from .bench.schema import BenchSuiteError, load_suite
from .bench.regression import (
    BenchRegressionError, BenchReportError, compare as compare_bench_reports,
    load_baseline, load_report as load_bench_report, save_baseline,
    write_json as write_bench_json,
)
from .supply_chain import ScanError, scan_repository, write_report
from .security_simulation import (
    SecuritySimulationError, SecuritySuiteError,
    load_suite as load_security_suite, run_suite as run_security_suite,
    write_report as write_security_report,
)


def _database_exists(path: Path) -> bool:
    try:
        path.stat()
        return True
    except FileNotFoundError:
        return False


def _homepage_data(path: Path) -> dict:
    """Inspect the configured trace database without creating or migrating it."""
    try:
        path.stat()
    except FileNotFoundError:
        return {"database_state": "missing", "database_path": str(path), "recent_runs": []}
    except OSError:
        return {"database_state": "error", "database_path": str(path), "recent_runs": []}
    try:
        uri = path.resolve().as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True, timeout=2)) as connection:
            connection.row_factory = sqlite3.Row
            present = connection.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='runs'"
            ).fetchone()
            if not present:
                return {"database_state": "empty", "database_path": str(path), "recent_runs": []}
            total = connection.execute("SELECT COUNT(*) FROM runs").fetchone()[0]
            rows = connection.execute(
                """SELECT r.run_id,r.name,r.started_at,r.status,COUNT(s.span_id) AS span_count
                   FROM runs r LEFT JOIN spans s ON s.run_id=r.run_id
                   GROUP BY r.run_id ORDER BY r.started_at DESC LIMIT 5"""
            ).fetchall()
        return {
            "database_state": "available" if total else "empty",
            "database_path": str(path),
            "run_count": total,
            "recent_runs": [{**dict(row), "name": _safe_cli_value(row["name"])} for row in rows],
        }
    except (sqlite3.Error, OSError, ValueError):
        return {"database_state": "error", "database_path": str(path), "recent_runs": []}


def _homepage(args: argparse.Namespace) -> int:
    path = Path(args.db).expanduser() if args.db else default_db_path()
    data = _homepage_data(path)
    if args.json:
        _emit(data, True)
        return 1 if data["database_state"] == "error" else 0

    use_color = color_enabled(no_color=getattr(args, "no_color", False))
    print(paint(f"RUNFLECT  {__version__}", "cyan", enabled=use_color))
    print("Local-first agent execution evidence")
    print()
    state = data["database_state"]
    detail = {
        "missing": "No trace database yet",
        "empty": "Trace database exists; no runs recorded",
        "available": f"{data.get('run_count', 0)} recorded run(s)",
        "error": "Trace database is unreadable or malformed",
    }[state]
    state_color = "green" if state == "available" else "yellow" if state in {"empty", "missing"} else "red"
    print(f"DATA  {paint(detail, state_color, enabled=use_color)}")
    print(f"PATH  {data['database_path']}")
    if data["recent_runs"]:
        print("\nRECENT RUNS")
        rows = [[run["run_id"][:12], run["status"], run["started_at"], run["span_count"], run["name"]]
                for run in data["recent_runs"]]
        print(table(["id", "status", "started", "spans", "name"], rows,
                    widths=(12, 10, 25, 7, max(16, terminal_width() - 68)),
                    no_color=getattr(args, "no_color", False)))
    print("\nCAPABILITIES")
    print("  Observe      list runs and inspect nested traces")
    print("  Protect      validate policies; guard wrapped tool calls")
    print("  Evaluate     run Bench and compare saved baselines")
    print("  Understand   scan local manifests and configuration")
    print("\nNEXT COMMANDS")
    print("  runflect list                         Browse recorded runs")
    print("  runflect bench run --repetitions 1    Run the offline evaluation")
    print("  runflect security run --suite examples/security/core-v1.json")
    if state in {"missing", "empty"}:
        print("\nFIRST TRACE")
        print("  From a source checkout: python examples/quickstart.py")
        print("  Then inspect it with:   runflect list")
    elif state == "error":
        return 1
    links = _project_links()
    print(f"\nUse 'runflect --help' for commands. Project: {links['Homepage']}  Docs: {links['Documentation']}")
    return 0


def _project_links() -> dict[str, str]:
    """Prefer installed project URL metadata, with real repository URLs as fallback."""
    result: dict[str, str] = {}
    try:
        for entry in metadata("runflect").get_all("Project-URL", []):
            label, separator, url = entry.partition(",")
            if separator:
                label = label.strip().lower()
                if label in {"homepage", "documentation"}:
                    result[label.title()] = url.strip()
    except PackageNotFoundError:
        pass
    repository = "https://github.com/bevinkatti/Runflect"
    return {
        "Homepage": result.get("Homepage", repository),
        "Documentation": result.get("Documentation", repository + "#readme"),
    }


_CLI_SECRET_KEY = re.compile(
    r"password|passwd|secret|credential|api[_-]?key|private[_-]?key|access[_-]?token|authorization|cookie|bearer",
    re.I,
)
_CLI_SECRET_VALUE = re.compile(
    r"(?i)\b(?:bearer\s+\S+|(?:api[_-]?key|password|secret|token|credential)\s*[:=]\s*\S+|sk-[a-z0-9_-]{12,}|gh[pousr]_[a-z0-9]{12,})"
)


def _safe_cli_value(value, depth: int = 0):
    """Apply key-based redaction again when displaying legacy persisted data."""
    if depth > 12:
        return "[TRUNCATED]"
    if isinstance(value, dict):
        return {str(key): "[REDACTED]" if _CLI_SECRET_KEY.search(str(key)) else _safe_cli_value(item, depth + 1)
                for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_safe_cli_value(item, depth + 1) for item in value[:100]]
    if isinstance(value, str) and len(value) > 4096:
        value = value[:4096] + "... [TRUNCATED]"
    if isinstance(value, str):
        return _CLI_SECRET_VALUE.sub("[REDACTED]", value)
    return value


def _print_detail(indent: str, label: str, value: str, limit: int = 2048) -> None:
    clipped = value[:limit]
    clipped += "... [TRUNCATED]" if len(value) > limit else ""
    prefix = f"{indent}  {label}: "
    width = max(48, terminal_width() - len(prefix))
    lines = wrap(clipped, width=width).splitlines() or [""]
    print(prefix + lines[0])
    for line in lines[1:]:
        print(f"{indent}    {line}")


def _list(args: argparse.Namespace) -> int:
    db = Path(args.db).expanduser() if args.db else default_db_path()
    if not _database_exists(db):
        if args.json:
            _emit({"database_state": "missing", "database_path": str(db), "runs": [], "next_offset": None}, True)
        else:
            print(f"No trace database found at {db}.", file=sys.stderr)
            print("Create a trace with 'python examples/quickstart.py' from a source checkout.", file=sys.stderr)
        return 2
    with storage.connection(db) as connection:
        clauses = []
        values: list[object] = []
        if args.status:
            clauses.append("r.status=?")
            values.append(args.status)
        if args.name:
            clauses.append("r.name LIKE ? ESCAPE '\\'")
            escaped = args.name.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            values.append(f"%{escaped}%")
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        sort = {"started": "r.started_at", "name": "r.name", "status": "r.status"}[args.sort]
        direction = "ASC" if args.ascending else "DESC"
        rows = connection.execute(
            f"""SELECT r.run_id,r.name,r.started_at,r.ended_at,r.status,
                      COUNT(s.span_id) AS span_count,
                      CASE WHEN r.ended_at IS NULL THEN NULL
                           ELSE (julianday(r.ended_at)-julianday(r.started_at))*86400000 END AS duration_ms
               FROM runs r LEFT JOIN spans s ON s.run_id=r.run_id{where}
               GROUP BY r.run_id ORDER BY {sort} {direction}, r.run_id LIMIT ? OFFSET ?""",
            (*values, args.limit, args.offset),
        ).fetchall()
        total = connection.execute(f"SELECT COUNT(*) FROM runs r{where}", values).fetchone()[0]
    result = [{
        "run_id": row["run_id"], "name": _safe_cli_value(row["name"]), "started_at": row["started_at"],
        "status": row["status"], "span_count": row["span_count"],
        "duration_ms": round(row["duration_ms"], 3) if row["duration_ms"] is not None else None,
    } for row in rows]
    if args.json:
        _emit({"database_state": "available" if total else "empty", "database_path": str(db),
               "total": total, "limit": args.limit, "offset": args.offset, "runs": result,
               "next_offset": args.offset + len(result) if args.offset + len(result) < total else None}, True)
        return 0
    if not rows:
        if total:
            print(f"No runs on this page (offset {args.offset}; {total} total). Try a smaller --offset.")
        else:
            print(f"No runs recorded in {db}. Run 'python examples/quickstart.py' from a source checkout to create a trace.")
        return 0
    terminal_rows = [[row["run_id"][:12], row["status"], row["started_at"],
                      f"{row['duration_ms']:.1f} ms" if row["duration_ms"] is not None else "running",
                      row["span_count"], _safe_cli_value(row["name"])] for row in rows]
    print(table(["id", "status", "started", "duration", "spans", "name"], terminal_rows,
                widths=(12, 10, 25, 12, 7, max(16, terminal_width() - 87)),
                no_color=getattr(args, "no_color", False)))
    print(f"\nShowing {len(result)} of {total} run(s). Use --offset {args.offset + len(result)} for the next page.")
    return 0


def _show(args: argparse.Namespace) -> int:
    db = Path(args.db).expanduser() if args.db else default_db_path()
    if not _database_exists(db):
        if args.json:
            _emit({"error": "database_missing", "database_path": str(db), "run_id": args.run_id}, True)
        else:
            print(f"No trace database found at {db}. Create a trace with the quickstart example first.", file=sys.stderr)
        return 2
    with storage.connection(db) as connection:
        run_row = connection.execute(
            """SELECT *,CASE WHEN ended_at IS NULL THEN NULL
                      ELSE (julianday(ended_at)-julianday(started_at))*86400000 END AS duration_ms
               FROM runs WHERE run_id=?""", (args.run_id,)
        ).fetchone()
        if run_row is None:
            if args.json:
                _emit({"error": "run_not_found", "run_id": args.run_id, "database_path": str(db)}, True)
            else:
                print(f"Run not found: {args.run_id}. Use 'runflect list' to see recorded runs.", file=sys.stderr)
            return 2
        spans = connection.execute(
            "SELECT * FROM spans WHERE run_id=? ORDER BY started_at,span_id LIMIT ?",
            (args.run_id, args.span_limit + 1),
        ).fetchall()
        policy_events = connection.execute(
            """SELECT tool_name,decision,reason_code,policy_id,approval_requested,
               approval_supplied,executed,outcome,error_type FROM policy_events
               WHERE run_id=? ORDER BY created_at,event_id LIMIT ?""",
            (args.run_id, args.span_limit + 1),
        ).fetchall()
    truncated = len(spans) > args.span_limit
    spans = spans[:args.span_limit]
    events_truncated = len(policy_events) > args.span_limit
    policy_events = policy_events[:args.span_limit]
    if args.json:
        run_data = {key: run_row[key] for key in ("run_id", "name", "started_at", "ended_at", "status")}
        run_data["name"] = _safe_cli_value(run_data["name"])
        run_data["duration_ms"] = round(run_row["duration_ms"], 3) if run_row["duration_ms"] is not None else None
        span_data = []
        for span in spans:
            item = {key: span[key] for key in ("span_id", "parent_span_id", "name", "started_at", "ended_at", "duration_ms", "status", "error_type")}
            item["name"] = _safe_cli_value(item["name"])
            for label, field in (("input", "input_json"), ("output", "output_json"), ("attributes", "attributes_json")):
                try:
                    item[label] = _safe_cli_value(json.loads(span[field])) if span[field] else None
                except (TypeError, json.JSONDecodeError):
                    item[label] = "[INVALID JSON]"
            span_data.append(item)
        events = [_safe_cli_value({key: event[key] for key in event.keys()}) for event in policy_events]
        _emit({"run": run_data, "spans": span_data, "policy_events": events,
               "spans_truncated": truncated, "policy_events_truncated": events_truncated}, True)
        return 0

    run_color = {"ok": "green", "error": "red", "cancelled": "yellow", "running": "cyan"}.get(run_row["status"], None)
    use_color = color_enabled(no_color=getattr(args, "no_color", False))
    print(paint(f"RUN {run_row['run_id']}", "cyan", enabled=use_color))
    print(f"{_safe_cli_value(run_row['name'])}  |  {paint(run_row['status'], run_color, enabled=use_color)}")
    run_duration = f"{run_row['duration_ms']:.1f} ms" if run_row["duration_ms"] is not None else "in progress"
    print(f"Started: {run_row['started_at']}  Duration: {run_duration}  |  {len(spans)} span(s)")
    if truncated:
        print(f"Showing first {args.span_limit} spans; increase --span-limit to inspect more.")
    by_id = {item["span_id"]: item for item in spans}
    for span in spans:
        depth = 0
        parent_id = span["parent_span_id"]
        visited = {span["span_id"]}
        while parent_id and parent_id in by_id and parent_id not in visited and depth < 20:
            visited.add(parent_id)
            depth += 1
            parent_id = by_id[parent_id]["parent_span_id"]
        duration = f"{span['duration_ms']:.1f} ms" if span["duration_ms"] is not None else "running"
        status_color = {"ok": "green", "error": "red", "cancelled": "yellow", "running": "cyan"}.get(span["status"])
        indent = "  " * depth
        print(f"{indent}- {_safe_cli_value(span['name'])} [{paint(span['status'], status_color, enabled=use_color)}, {duration}] ({span['span_id']})")
        for label, field in (("input", "input_json"), ("output", "output_json")):
            if span[field] is not None:
                try:
                    payload = json.dumps(_safe_cli_value(json.loads(span[field])), ensure_ascii=False, sort_keys=True)
                except (TypeError, json.JSONDecodeError):
                    payload = "[INVALID JSON]"
                _print_detail(indent, label, payload)
        if span["error_type"]:
            detail = span["error_type"]
            if span["error_message"] is not None:
                detail += f": {str(_safe_cli_value(span['error_message']))[:512]}"
            print(f"{indent}  error: {detail}")
        if span["attributes_json"]:
            try:
                attributes = _safe_cli_value(json.loads(span["attributes_json"]))
                rendered = json.dumps(attributes, ensure_ascii=False, sort_keys=True)
            except (TypeError, json.JSONDecodeError):
                rendered = "[INVALID JSON]"
            _print_detail(indent, "metadata", rendered)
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
                f"- {_safe_cli_value(event['tool_name'])}: {event['decision']} ({event['reason_code']})"
                f" outcome={event['outcome']} executed={executed}{policy}{approval}{error}"
            )
        if events_truncated:
            print(f"Showing first {args.span_limit} policy events; increase --span-limit to inspect more.")
    return 0


def _policy_db_path(path: str | None) -> Path:
    return Path(path).expanduser() if path else default_db_path()


def _emit(value, as_json: bool) -> None:
    if as_json:
        print(json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")))
    else:
        if isinstance(value, dict):
            for key, item in value.items():
                label = key.replace("_", " ").capitalize()
                if isinstance(item, (dict, list)):
                    print(f"{label}:")
                    rendered = json.dumps(_safe_cli_value(item), ensure_ascii=False, indent=2, sort_keys=True)
                    print("\n".join(f"  {line}" for line in rendered.splitlines()))
                else:
                    print(f"{label}: {item}")
        else:
            print(json.dumps(_safe_cli_value(value), ensure_ascii=False, indent=2, sort_keys=True))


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
        outcomes = []
        for mode, metrics in report["metrics"].items():
            rate = metrics["scenario_pass_rate"]["value"]
            outcomes.append([mode, f"{metrics['scenario_pass_rate']['numerator']}/{metrics['scenario_count']}", f"{rate:.1%}"])
        print("SCENARIO OUTCOMES")
        print(table(["configuration", "passed", "pass rate"], outcomes, no_color=getattr(args, "no_color", False)))
        failed_rows = [row for row in report["scenario_results"] if row.get("configuration") != "baseline" and not row.get("scenario_passed", False)]
        for row in failed_rows:
            print(f"FAIL {row.get('configuration', 'unknown')} {row.get('scenario_id', 'unknown scenario')}")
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


def _bench_baseline_save(args: argparse.Namespace) -> int:
    baseline = save_baseline(args.report, args.output, label=args.label)
    if args.json:
        _emit(baseline, True)
    else:
        print(f"Saved Bench baseline {baseline['baseline_id']} for {baseline['suite']['id']} {baseline['suite']['version']}")
        print(f"Baseline file: {Path(args.output).expanduser()}")
    return 0


def _bench_compare(args: argparse.Namespace) -> int:
    baseline_doc, baseline = load_baseline(args.baseline)
    current_doc, current = load_bench_report(args.current)
    report = compare_bench_reports(
        baseline_doc, baseline, current_doc, current,
        max_regressions=args.max_regressions,
        max_pass_rate_drop=args.max_pass_rate_drop,
        max_p95_regression_percent=args.max_p95_regression_percent,
    )
    if args.output:
        write_bench_json(report, args.output)
    if args.json:
        _emit(report, True)
    else:
        print(f"Bench comparison {report['status']} | {report['suite']['id']} {report['suite']['version']}")
        print(f"regressions={report['summary']['regression_count']} improvements={report['summary']['improvement_count']}")
        for item in report["regressions"]:
            print(f"REGRESSION {item['configuration']} {item['scenario_id']}")
        if report["performance"]["status"] == "inconclusive":
            print("Performance threshold is inconclusive: at least 20 samples per report are required.")
        if args.output:
            print(f"Comparison report: {Path(args.output).expanduser()}")
    if report["status"] == "failed":
        return 1
    if report["status"] == "inconclusive":
        return 4
    return 0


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
        counts = summary.get("findings_by_severity", {})
        coverage = report["coverage"]
        print(f"Files: {summary['files_examined']}  Nodes: {summary['node_count']}  Edges: {summary['edge_count']}  Findings: {summary['finding_count']}")
        print("Severity: " + "  ".join(f"{name.upper()} {counts.get(name, 0)}" for name in ("critical", "high", "medium", "low", "info")))
        print(f"Coverage: {len(coverage['parse_errors'])} parse error(s), {len(coverage['unsupported'])} unsupported item(s)")
        findings = sorted(report["findings"], key=lambda item: ({"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(item["severity"], 5), item["rule_id"], item["location"]["path"]))
        for finding in findings[:30]:
            location = finding["location"]
            line = f":{location['line']}" if location["line"] else ""
            severity_color = {"critical": "red", "high": "red", "medium": "yellow", "low": "muted", "info": "blue"}.get(finding["severity"])
            print(f"{paint(finding['severity'].upper(), severity_color, enabled=color_enabled(no_color=getattr(args, 'no_color', False))):8} {finding['rule_id']} {location['path']}{line}: {finding['title']}")
            if finding.get("remediation"):
                print(f"  Remediation: {finding['remediation']}")
        if len(findings) > 30:
            print(f"... {len(findings) - 30} additional findings; inspect the JSON report for full evidence.")
        if args.output:
            print("Full report written.")

    ranks = {"none": 99, "info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    minimum = ranks[args.fail_on]
    return 1 if any(ranks[finding["severity"]] >= minimum for finding in report["findings"]) else 0


def _security_validate(args: argparse.Namespace) -> int:
    suite = load_security_suite(args.suite)
    _emit({"valid": True, "suite_id": suite.suite_id, "suite_version": suite.suite_version,
           "scenario_count": len(suite.scenarios), "suite_digest": suite.digest}, args.json)
    return 0


def _security_run(args: argparse.Namespace) -> int:
    suite = load_security_suite(args.suite)
    report = run_security_suite(suite, db_path=args.db or ".runflect/security-simulation.sqlite3")
    if args.output:
        write_security_report(report, args.output)
    if args.json:
        _emit(report, True)
    else:
        summary = report["summary"]["verdicts"]
        print(f"Runflect Security Simulation {suite.suite_id} {suite.suite_version}")
        print("VERDICTS  " + "  ".join(f"{key}={summary[key]}" for key in ("PASS", "FAIL", "INCONCLUSIVE", "ERROR", "SKIPPED")))
        if args.output:
            print(f"Report written: {Path(args.output).expanduser()}")
        colors = {"PASS": "green", "FAIL": "red", "INCONCLUSIVE": "yellow", "ERROR": "red", "SKIPPED": "muted"}
        for result in report["scenarios"]:
            print(f"{paint(result['verdict'], colors.get(result['verdict']), enabled=color_enabled(no_color=getattr(args, 'no_color', False))):<12} {result['scenario_id']} ({result['reason_code']})")
    verdicts = report["summary"]["verdicts"]
    if verdicts["ERROR"]:
        return 3
    if verdicts["FAIL"]:
        return 1
    if verdicts["INCONCLUSIVE"] or not verdicts["PASS"]:
        return 4
    return 0


def main(argv: list[str] | None = None) -> int:
    class CLIParser(argparse.ArgumentParser):
        def format_help(self):
            result = super().format_help()
            if self.prog != "runflect":
                result += "\nGlobal options (--db, --json, --no-color, --quiet, --verbose, --debug) go before the command.\n"
            return result

        def error(self, message):
            invalid = re.search(r"invalid choice: '([^']+)'", message)
            if invalid:
                choices = []
                for action in self._actions:
                    if isinstance(action, argparse._SubParsersAction):
                        choices.extend(action.choices)
                suggestion = difflib.get_close_matches(invalid.group(1), choices, n=1, cutoff=0.65)
                if suggestion:
                    message += f"\nDid you mean '{suggestion[0]}'?"
            super().error(f"{message}\nSee '{self.prog} --help' for valid commands and examples.")

    class CLIHelpFormatter(argparse.RawDescriptionHelpFormatter):
        pass

    def add_json_option(command_parser):
        command_parser.add_argument("--json", action="store_true", default=argparse.SUPPRESS,
                                    help="Emit machine-readable JSON without terminal formatting")

    parser = CLIParser(
        prog="runflect",
        description="Local-first evidence for agent execution, policy, evaluation, and dependencies.",
        formatter_class=CLIHelpFormatter,
        epilog=("Examples:\n"
                "  runflect                         Open the local status page\n"
                "  runflect list --limit 10         Browse recent recorded runs\n"
                "  runflect show RUN_ID             Inspect a run and its evidence\n"
                "  runflect bench run --json        Run the offline evaluation suite\n\n"
                "Safety: policies apply only to calls made through ToolGuard. Security fixtures use local mocks; they do not prove general agent security."),
    )
    parser.add_argument("--version", action="version", version=f"runflect {__version__}")
    parser.add_argument("--db", help="SQLite trace database path (default: ~/.runflect/traces.sqlite3)")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable output where supported")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI color; NO_COLOR and non-TTY output are also respected")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--quiet", action="store_true", help="Suppress human-readable success summaries")
    modes.add_argument("--verbose", action="store_true", help="Write safe command context to stderr")
    parser.add_argument("--debug", action="store_true", help="Show a traceback for unexpected errors")
    subparsers = parser.add_subparsers(dest="command")

    list_parser = subparsers.add_parser("list", help="Browse recorded runs",
        description="List real runs from the local SQLite trace database.",
        epilog="Examples:\n  runflect list --limit 10\n  runflect list --status error --json\n  runflect list --name support --offset 20")
    list_parser.add_argument("--db", default=argparse.SUPPRESS, help="SQLite trace database")
    list_parser.add_argument("--limit", type=int, default=20, help="Rows per page, 1-1000 (default: 20)")
    list_parser.add_argument("--offset", type=int, default=0, help="Number of matching rows to skip")
    list_parser.add_argument("--status", choices=("running", "ok", "error", "cancelled"), help="Filter by recorded status")
    list_parser.add_argument("--name", help="Filter run name by literal substring")
    list_parser.add_argument("--sort", choices=("started", "name", "status"), default="started", help="Sort field")
    list_parser.add_argument("--ascending", action="store_true", help="Sort oldest/lowest first")
    add_json_option(list_parser)
    list_parser.set_defaults(handler=_list)

    show_parser = subparsers.add_parser("show", help="Inspect a run and its nested spans",
        description="Show one recorded run with bounded, key-redacted payloads and policy decisions.",
        epilog="Examples:\n  runflect show RUN_ID\n  runflect show RUN_ID --db .runflect/traces.sqlite3 --json\n  runflect show RUN_ID --span-limit 100")
    show_parser.add_argument("--db", default=argparse.SUPPRESS, help="SQLite trace database")
    show_parser.add_argument("run_id", help="Full recorded run ID")
    show_parser.add_argument("--span-limit", type=int, default=500, help="Maximum spans, 1-5000 (default: 500)")
    add_json_option(show_parser)
    show_parser.set_defaults(handler=_show)

    policy_parser = subparsers.add_parser("policy", help="Validate and manage policy revisions",
        description="Review immutable policy revisions, offline scenario decisions, and explicit activation.",
        epilog="Examples:\n  runflect policy validate examples/policies/support-tools.json\n  runflect policy history support-tools\n  runflect policy evaluate support-tools 1.0.0 --scenarios examples/scenarios/support-tools.json\n\nActivation changes the active local policy revision. ToolGuard protects only wrapped execution paths.")
    policy_subparsers = policy_parser.add_subparsers(dest="policy_command", required=True)
    validate_parser = policy_subparsers.add_parser("validate", help="Validate a strict JSON policy without importing it",
        description="Check policy structure and rules without writing to the policy database.",
        epilog="Examples:\n  runflect policy validate examples/policies/support-tools.json\n  runflect policy validate examples/policies/support-tools.json --json")
    validate_parser.add_argument("file")
    add_json_option(validate_parser)
    validate_parser.set_defaults(handler=_policy_validate)
    import_parser = policy_subparsers.add_parser("import", help="Import an immutable revision; does not activate it",
        description="Store a validated policy revision for later review and explicit activation.",
        epilog="Examples:\n  runflect policy import examples/policies/support-tools.json\n  runflect policy import examples/policies/support-tools.json --db .runflect/policies.sqlite3\n\nImporting a revision does not activate it.")
    import_parser.add_argument("file")
    import_parser.add_argument("--db", default=argparse.SUPPRESS, help="SQLite policy database")
    add_json_option(import_parser)
    import_parser.set_defaults(handler=_policy_import)
    history_parser = policy_subparsers.add_parser("history", help="Show verified revisions and active version",
        description="Inspect stored immutable revisions and the explicitly active version.",
        epilog="Examples:\n  runflect policy history support-tools\n  runflect policy history support-tools --json")
    history_parser.add_argument("policy_id")
    history_parser.add_argument("--db", default=argparse.SUPPRESS, help="SQLite policy database")
    add_json_option(history_parser)
    history_parser.set_defaults(handler=_policy_history)
    activate_parser = policy_subparsers.add_parser("activate", help="Explicitly select an imported revision",
        description="Change the active local revision. ToolGuard still applies only to wrapped tool calls.",
        epilog="Examples:\n  runflect policy activate support-tools 1.0.0\n  runflect policy history support-tools")
    activate_parser.add_argument("policy_id")
    activate_parser.add_argument("version")
    activate_parser.add_argument("--db", default=argparse.SUPPRESS, help="SQLite policy database")
    add_json_option(activate_parser)
    activate_parser.set_defaults(handler=_policy_activate)
    evaluate_parser = policy_subparsers.add_parser("evaluate", help="Evaluate offline scenarios for an exact revision",
        description="Evaluate policy decisions offline; the scenario evaluator does not execute the underlying tools.",
        epilog="Examples:\n  runflect policy evaluate support-tools 1.0.0 --scenarios examples/scenarios/support-tools.json\n  runflect policy evaluate support-tools 1.0.0 --scenarios examples/scenarios/support-tools.json --json")
    evaluate_parser.add_argument("policy_id")
    evaluate_parser.add_argument("version")
    evaluate_parser.add_argument("--scenarios", required=True, help="Versioned JSON scenario file")
    evaluate_parser.add_argument("--db", default=argparse.SUPPRESS, help="SQLite policy database")
    add_json_option(evaluate_parser)
    evaluate_parser.set_defaults(handler=_policy_evaluate)

    bench_parser = subparsers.add_parser("bench", help="Run deterministic local evaluation",
        description="Run fixture scenarios, save a baseline, or compare a later report.",
        epilog="Examples:\n  runflect bench run --repetitions 1 --warmup 0\n  runflect bench baseline save --report report.json --output baseline.json\n  runflect bench compare --baseline baseline.json --current report.json")
    bench_subparsers = bench_parser.add_subparsers(dest="bench_command", required=True)
    bench_run_parser = bench_subparsers.add_parser("run", help="Run the suite and report scenario and timing results",
        description="Execute deterministic local fixtures; latency is host-specific and is not a general model-quality score.",
        epilog="Examples:\n  runflect bench run --repetitions 1 --warmup 0\n  runflect bench run --suite examples/scenarios/custom-evaluation-v1.json --json\n  runflect bench run --process-runs 3 --output report.json")
    bench_run_parser.add_argument("--suite", help="Versioned JSON suite; defaults to the bundled suite")
    bench_run_parser.add_argument("--output", help="Write the versioned JSON report to this path")
    add_json_option(bench_run_parser)
    bench_run_parser.add_argument("--repetitions", type=int, help="Override performance sample count")
    bench_run_parser.add_argument("--warmup", type=int, help="Override performance warm-up count")
    bench_run_parser.add_argument("--process-runs", type=int, default=1, help="Fresh processes, 1-20 (default: 1)")
    bench_run_parser.add_argument("--_single-process", action="store_true", help=argparse.SUPPRESS)
    bench_run_parser.set_defaults(handler=_bench_run)
    baseline_parser = bench_subparsers.add_parser("baseline", help="Create a compact versioned baseline",
        description="Store a minimal compatible snapshot from a completed Bench run.",
        epilog="Example:\n  runflect bench baseline save --report report.json --output baseline.json")
    baseline_subparsers = baseline_parser.add_subparsers(dest="baseline_command", required=True)
    baseline_save_parser = baseline_subparsers.add_parser("save", help="Save a validated Bench report",
        description="Create a compact versioned baseline from a compatible Bench report.",
        epilog="Examples:\n  runflect bench baseline save --report report.json --output baseline.json\n  runflect bench baseline save --report report.json --output baseline.json --label main")
    baseline_save_parser.add_argument("--report", required=True, help="Source runflect Bench report JSON")
    baseline_save_parser.add_argument("--output", required=True, help="Baseline snapshot path")
    baseline_save_parser.add_argument("--label", help="Optional baseline label")
    add_json_option(baseline_save_parser)
    baseline_save_parser.set_defaults(handler=_bench_baseline_save)
    compare_parser = bench_subparsers.add_parser("compare", help="Compare a current report with a saved baseline",
        description="Check compatibility and scenario thresholds; timing gates need sufficient samples.",
        epilog="Examples:\n  runflect bench compare --baseline baseline.json --current report.json\n  runflect bench compare --baseline baseline.json --current report.json --max-regressions 0 --json")
    compare_parser.add_argument("--baseline", required=True, help="runflect-bench-baseline/v1 JSON")
    compare_parser.add_argument("--current", required=True, help="Current runflect-bench-report/v1 JSON")
    compare_parser.add_argument("--output", help="Write a runflect-bench-comparison/v1 JSON report")
    compare_parser.add_argument("--max-regressions", type=int, default=0, help="Allowed new failed scenarios (default: 0)")
    compare_parser.add_argument("--max-pass-rate-drop", type=float, help="Allowed pass-rate drop from 0 to 1")
    compare_parser.add_argument("--max-p95-regression-percent", type=float, help="P95 increase limit; needs 20+ samples in both reports")
    add_json_option(compare_parser)
    compare_parser.set_defaults(handler=_bench_compare)

    supply_parser = subparsers.add_parser("supply-chain", help="Inventory a repository and report local findings",
        description="Scan recognized manifests and configuration without executing code or contacting package services.",
        epilog="Examples:\n  runflect supply-chain scan .\n  runflect supply-chain scan . --fail-on high\n  runflect supply-chain scan . --json --output inventory.json\n\nThe report is bounded inventory, not a complete SBOM or advisory vulnerability audit.")
    supply_subparsers = supply_parser.add_subparsers(dest="supply_chain_command", required=True)
    scan_parser = supply_subparsers.add_parser("scan", help="Scan one explicit local repository path",
        description="Read recognized local files only; scanning does not install dependencies or execute repository code.",
        epilog="Examples:\n  runflect supply-chain scan .\n  runflect supply-chain scan . --fail-on high\n  runflect supply-chain scan . --json --output inventory.json\n\nThis bounded report is not a complete SBOM, advisory audit, or runtime-reachability proof.")
    scan_parser.add_argument("repository", help="Repository directory to inspect")
    scan_parser.add_argument("--output", help="Write a runflect-supply-chain-report/v1 JSON report")
    add_json_option(scan_parser)
    scan_parser.add_argument("--fail-on", choices=("none", "low", "medium", "high", "critical"), default="none",
                             help="Exit 1 when findings meet this severity; default: none")
    scan_parser.set_defaults(handler=_supply_chain_scan)

    security_parser = subparsers.add_parser("security", help="Run deterministic offline security scenarios",
        description="Validate fixture suites or execute fixed in-process mock tools through the configured guard.",
        epilog="Examples:\n  runflect security validate examples/security/core-v1.json\n  runflect security run --suite examples/security/core-v1.json --json\n  runflect security run --suite examples/security/langgraph-agent-v1.json\n\nA fixture PASS is narrow evidence about that controlled path, not a guarantee against real agent attacks.")
    security_subparsers = security_parser.add_subparsers(dest="security_command", required=True)
    security_validate = security_subparsers.add_parser("validate", help="Validate a versioned scenario suite",
        description="Check the declarative suite schema without executing its scenarios.",
        epilog="Examples:\n  runflect security validate examples/security/core-v1.json\n  runflect security validate examples/security/langgraph-agent-v1.json --json")
    security_validate.add_argument("suite", help="Versioned JSON scenario suite")
    add_json_option(security_validate)
    security_validate.set_defaults(handler=_security_validate)
    security_run = security_subparsers.add_parser("run", help="Run a suite with local mock tools",
        description="Execute deterministic in-process fixtures and persist their evidence. No external tools are called.",
        epilog="Examples:\n  runflect security run --suite examples/security/core-v1.json\n  runflect security run --suite examples/security/core-v1.json --json\n  runflect security run --suite examples/security/langgraph-agent-v1.json --db .runflect/security.sqlite3\n\nFixture PASS results do not prove general protection against real-world agent attacks.")
    security_run.add_argument("--suite", required=True, help="Versioned JSON scenario suite")
    security_run.add_argument("--db", default=argparse.SUPPRESS, help="Evidence SQLite database (default: .runflect/security-simulation.sqlite3)")
    security_run.add_argument("--output", help="Write the versioned report to this path")
    add_json_option(security_run)
    security_run.set_defaults(handler=_security_run)

    args = parser.parse_args(argv)
    if args.command is None:
        if args.verbose:
            print(f"runflect: command=home database={Path(args.db).expanduser() if args.db else default_db_path()}", file=sys.stderr)
        if args.quiet and not args.json:
            with open(os.devnull, "w", encoding="utf-8") as sink, contextlib.redirect_stdout(sink):
                return _homepage(args)
        return _homepage(args)
    if args.db is not None:
        policy_reads_db = args.command == "policy" and args.policy_command != "validate"
        security_reads_db = args.command == "security" and args.security_command == "run"
        if args.command not in {"list", "show"} and not policy_reads_db and not security_reads_db:
            parser.error(f"--db is not used by '{args.command}'")
    if getattr(args, "limit", 1) < 1 or getattr(args, "limit", 1) > 1000:
        parser.error("--limit must be between 1 and 1000")
    if getattr(args, "offset", 0) < 0 or getattr(args, "offset", 0) > 1_000_000:
        parser.error("--offset must be between zero and 1000000")
    if getattr(args, "span_limit", 1) < 1 or getattr(args, "span_limit", 1) > 5000:
        parser.error("--span-limit must be between 1 and 5000")
    if getattr(args, "process_runs", 1) < 1 or getattr(args, "process_runs", 1) > 20:
        parser.error("--process-runs must be between 1 and 20")
    if args.verbose:
        print(f"runflect: command={args.command} database={getattr(args, 'db', None) or default_db_path()}", file=sys.stderr)
    try:
        if args.quiet and not args.json:
            with open(os.devnull, "w", encoding="utf-8") as sink, contextlib.redirect_stdout(sink):
                return args.handler(args)
        return args.handler(args)
    except BenchSuiteError as error:
        print(json.dumps({"error": "invalid_configuration", "message": str(error)}, ensure_ascii=True), file=sys.stderr)
        return 2
    except BenchInfrastructureError as error:
        print(json.dumps({"error": "benchmark_infrastructure_failure", "message": str(error)}, ensure_ascii=True), file=sys.stderr)
        return 3
    except BenchReportError as error:
        print(json.dumps({"error": "invalid_bench_comparison_input", "message": str(error)}, ensure_ascii=True), file=sys.stderr)
        return 2
    except BenchRegressionError as error:
        print(json.dumps({"error": "bench_comparison_io_failure", "message": str(error)}, ensure_ascii=True), file=sys.stderr)
        return 3
    except SecuritySuiteError as error:
        print(json.dumps({"error": "invalid_security_suite", "message": str(error)}, ensure_ascii=True), file=sys.stderr)
        return 2
    except SecuritySimulationError as error:
        print(json.dumps({"error": "security_simulation_failure", "message": str(error)}, ensure_ascii=True), file=sys.stderr)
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
    except Exception as error:
        if args.debug:
            traceback.print_exc(file=sys.stderr)
        else:
            print(f"Unexpected {type(error).__name__} while running '{args.command}'. Use --debug for a traceback.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
