"""Policy lifecycle CLI commands."""

from __future__ import annotations

import argparse

from ..policy_files import PolicyStore, evaluate_scenarios, read_scenarios, validate_file
from .common import _emit, _policy_db_path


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
