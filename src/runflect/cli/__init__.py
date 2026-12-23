"""Command-line inspection for local Runflect traces."""

from __future__ import annotations

import argparse
import contextlib
import difflib
import json
import os
import re
import sqlite3
import sys
import traceback
from pathlib import Path

from .. import __version__
from ..bench.regression import BenchRegressionError, BenchReportError
from ..bench.runner import BenchInfrastructureError, run_benchmark
from ..bench.schema import BenchSuiteError
from ..policy_files import PolicyFileError
from ..recorder import default_db_path
from ..security_simulation import (
    SecuritySimulationError,
    SecuritySuiteError,
    run_suite as run_security_suite,
)
from ..supply_chain import ScanError
from .bench import _bench_baseline_save, _bench_compare, _bench_run
from .common import (
    _database_exists,
    _emit,
    _policy_db_path,
    _print_detail,
    _project_links,
    _safe_cli_value,
)
from .home import _homepage, _homepage_data
from .policy import (
    _policy_activate,
    _policy_evaluate,
    _policy_history,
    _policy_import,
    _policy_validate,
)
from .runs import _list, _show
from .security import _security_run, _security_validate
from .supply_chain import _supply_chain_scan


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


__all__ = [
    "_bench_baseline_save",
    "_bench_compare",
    "_bench_run",
    "_database_exists",
    "_emit",
    "_homepage",
    "_homepage_data",
    "_list",
    "_policy_activate",
    "_policy_db_path",
    "_policy_evaluate",
    "_policy_history",
    "_policy_import",
    "_policy_validate",
    "_print_detail",
    "_project_links",
    "_safe_cli_value",
    "_security_run",
    "_security_validate",
    "_show",
    "_supply_chain_scan",
    "main",
    "run_benchmark",
    "run_security_suite",
]
