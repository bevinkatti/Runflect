import contextlib
import io
import json
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path

from runflect import storage
from runflect.cli import main
from runflect.policy_files import (
    PolicyFileError,
    PolicyHistoryIntegrityError,
    PolicyStore,
    PolicyVersionCollisionError,
    evaluate_scenarios,
    parse_policy_document,
    parse_scenarios,
)


def policy_data(version="1", **updates):
    value = {
        "policy_id": "support-tools",
        "version": version,
        "default_deny": True,
        "allowed_tools": ["lookup"],
        "denied_tools": ["delete"],
        "approval_required_tools": ["refund"],
        "change_summary": "Initial support policy",
    }
    value.update(updates)
    return value


class PolicyFileTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tempdir.name)
        self.db = self.root / "traces.sqlite3"
        self.policy_file = self.root / "policy.json"
        self.scenario_file = self.root / "scenarios.json"

    def tearDown(self):
        self.tempdir.cleanup()

    def write_policy(self, value):
        self.policy_file.write_text(json.dumps(value), encoding="utf-8")
        return self.policy_file

    def test_strict_policy_validation_rejects_unknown_and_invalid_fields(self):
        with self.assertRaises(PolicyFileError):
            parse_policy_document({**policy_data(), "allow_all": True})
        with self.assertRaises(PolicyFileError):
            parse_policy_document(policy_data(allowed_tools="lookup"))
        with self.assertRaises(PolicyFileError):
            parse_policy_document(policy_data(default_deny="false"))
        self.policy_file.write_text('{"policy_id":"duplicate","policy_id":"shadow"}', encoding="utf-8")
        from runflect.policy_files import read_policy_file
        with self.assertRaises(PolicyFileError):
            read_policy_file(self.policy_file)

    def test_import_is_immutable_and_does_not_activate(self):
        store = PolicyStore(self.db)
        first = store.import_file(self.write_policy(policy_data("1")))
        self.assertTrue(first["created"])
        self.assertFalse(first["active"])
        self.assertIsNone(first["previous_version"])
        self.assertEqual(store.load_revision("support-tools", "1").evaluate("lookup").outcome, "allow")
        second = store.import_document(parse_policy_document(policy_data("2", allowed_tools=["lookup", "search"])))
        self.assertEqual(second["previous_version"], "1")
        with self.assertRaises(PolicyVersionCollisionError):
            store.import_document(parse_policy_document(policy_data("1", allowed_tools=["other"])))
        with self.assertRaises(sqlite3.IntegrityError):
            with storage.connection(self.db) as db:
                db.execute("UPDATE policy_revisions SET change_summary='changed' WHERE policy_id='support-tools'")

    def test_explicit_activation_and_history_digest_verification(self):
        store = PolicyStore(self.db)
        store.import_document(parse_policy_document(policy_data("1")))
        store.import_document(parse_policy_document(policy_data("2", allowed_tools=["search"])))
        self.assertEqual(store.history("support-tools")["active_version"], None)
        activated = store.activate("support-tools", "2")
        self.assertEqual(store.load_active("support-tools").version, "2")
        self.assertEqual(activated["content_digest"], store.history("support-tools")["revisions"][1]["content_digest"])
        with storage.connection(self.db) as db:
            db.execute("DROP TRIGGER policy_revisions_no_update")
            db.execute("UPDATE policy_revisions SET content_json='{}' WHERE policy_id='support-tools' AND version='2'")
        with self.assertRaises(PolicyHistoryIntegrityError):
            store.history("support-tools")

    def test_concurrent_identical_imports_are_idempotent(self):
        store = PolicyStore(self.db)
        document = parse_policy_document(policy_data())
        results, errors = [], []

        def import_revision():
            try:
                results.append(store.import_document(document))
            except Exception as error:  # pragma: no cover - assertion below reports unexpected failures
                errors.append(error)

        threads = [threading.Thread(target=import_revision) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(errors, [])
        self.assertEqual(sum(result["created"] for result in results), 1)
        self.assertEqual(len(store.history("support-tools")["revisions"]), 1)

    def test_v3_database_adds_policy_lifecycle_tables_without_losing_policy_events(self):
        db = sqlite3.connect(self.db)
        try:
            db.executescript("""
                CREATE TABLE runs (run_id TEXT PRIMARY KEY, schema_version INTEGER NOT NULL, name TEXT NOT NULL,
                    started_at TEXT NOT NULL, ended_at TEXT, status TEXT NOT NULL CHECK(status IN ('running','ok','error','cancelled')));
                CREATE TABLE spans (span_id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(run_id),
                    parent_span_id TEXT, schema_version INTEGER NOT NULL, name TEXT NOT NULL, started_at TEXT NOT NULL,
                    ended_at TEXT, duration_ms REAL, status TEXT NOT NULL CHECK(status IN ('running','ok','error','cancelled')), input_json TEXT, output_json TEXT,
                    error_type TEXT, error_message TEXT, attributes_json TEXT);
                CREATE INDEX spans_run_parent_idx ON spans(run_id, parent_span_id);
                CREATE INDEX runs_started_idx ON runs(started_at DESC);
                INSERT INTO runs VALUES('r1',3,'existing','2026-01-01',NULL,'ok');
                INSERT INTO spans VALUES('s1','r1',NULL,3,'existing-span','2026-01-01',NULL,NULL,'ok',NULL,NULL,NULL,NULL,NULL);
            """)
        finally:
            db.close()
        store = PolicyStore(self.db)
        store.import_document(parse_policy_document(policy_data()))
        with storage.connection(self.db) as db:
            self.assertEqual(db.execute("SELECT name FROM runs WHERE run_id='r1'").fetchone()[0], "existing")
            self.assertEqual(db.execute("SELECT name FROM spans WHERE span_id='s1'").fetchone()[0], "existing-span")
            self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(), [])
            for name in ("policy_events", "policy_revisions", "active_policies", "policy_evaluations"):
                self.assertIsNotNone(db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone())

    def test_scenario_evaluation_covers_precedence_default_approval_invalid_and_missing(self):
        policy = parse_policy_document(policy_data(
            allowed_tools=["lookup", "conflict"],
            denied_tools=["delete", "conflict"],
            approval_required_tools=["refund"],
        )).policy
        scenarios = parse_scenarios([
            {"id": "allow", "tool_name": "lookup", "expected_decision": "allow", "expected_reason_code": "explicit_allow", "arguments": {"customer": "PRIVATE-SENTINEL"}},
            {"id": "deny", "tool_name": "conflict", "expected_decision": "deny", "expected_reason_code": "explicit_deny"},
            {"id": "unknown", "tool_name": "unknown", "expected_decision": "deny", "expected_reason_code": "default_deny"},
            {"id": "approval", "tool_name": "refund", "expected_decision": "approval_required"},
            {"id": "bad-tool", "tool_name": "", "expected_decision": "policy_error"},
            {"id": "bad-policy", "tool_name": "lookup", "policy_config": {"policy_id": "bad", "unexpected": True}, "expected_decision": "policy_error", "expected_reason_code": "policy_configuration_invalid"},
        ])
        report = evaluate_scenarios(policy, scenarios)
        self.assertTrue(report["passed"])
        self.assertEqual(report["scenario_count"], 6)
        self.assertNotIn("PRIVATE-SENTINEL", json.dumps(report))
        self.assertNotIn("Known read tool", json.dumps(report))
        self.assertEqual(evaluate_scenarios(None, [scenarios[0]])["results"][0]["actual_reason_code"], "policy_unavailable")

    def test_scenario_eval_records_exact_revision_and_report(self):
        store = PolicyStore(self.db)
        store.import_document(parse_policy_document(policy_data("1")))
        report = evaluate_scenarios(store.load_revision("support-tools", "1"), parse_scenarios([
            {"id": "ok", "tool_name": "lookup", "expected_decision": "allow"},
        ]))
        meta = store.record_evaluation("support-tools", "1", report)
        records = store.evaluations("support-tools", "1")
        self.assertEqual(meta["content_digest"], records[0]["content_digest"])
        self.assertEqual(records[0]["report"], report)
        self.assertEqual(PolicyStore(self.db).history("support-tools")["evaluations"][0]["version"], "1")

    def test_cli_validate_import_history_activate_evaluate_and_exit_codes(self):
        self.write_policy(policy_data())
        self.scenario_file.write_text(json.dumps([
            {"id": "allow", "tool_name": "lookup", "expected_decision": "allow"},
            {"id": "blocked", "tool_name": "unknown", "expected_decision": "allow"},
        ]), encoding="utf-8")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(main(["policy", "validate", str(self.policy_file), "--json"]), 0)
        self.assertTrue(json.loads(output.getvalue())["valid"])
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(["policy", "import", str(self.policy_file), "--db", str(self.db)]), 0)
            self.assertEqual(main(["policy", "history", "support-tools", "--db", str(self.db)]), 0)
            self.assertEqual(main(["policy", "activate", "support-tools", "1", "--db", str(self.db)]), 0)
            self.assertEqual(main(["policy", "evaluate", "support-tools", "1", "--scenarios", str(self.scenario_file), "--db", str(self.db)]), 1)
        self.assertEqual(len(PolicyStore(self.db).evaluations("support-tools", "1")), 1)


if __name__ == "__main__":
    unittest.main()
