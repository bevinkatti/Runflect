import asyncio
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from runflect import storage
from runflect.policy import (
    ApprovalRequiredError,
    AuditWriteError,
    InvalidApprovalError,
    PolicyConfigurationError,
    PolicyEvaluationError,
    ToolDenied,
    ToolGuard,
    ToolPolicy,
)


class ToolPolicyTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.db = Path(self.tempdir.name) / "policy.sqlite3"

    def tearDown(self):
        self.tempdir.cleanup()

    def events(self):
        connection = sqlite3.connect(self.db)
        try:
            connection.row_factory = sqlite3.Row
            return [dict(row) for row in connection.execute("SELECT * FROM policy_events ORDER BY created_at,event_id")]
        finally:
            connection.close()

    def test_explicit_allow_executes_once_and_audits_outcome(self):
        calls = []
        guard = ToolGuard(ToolPolicy("p1", allowed_tools={"lookup"}), db_path=self.db)
        wrapped = guard.wrap("lookup", lambda query: calls.append(query) or f"found:{query}")
        self.assertEqual(wrapped("refund"), "found:refund")
        self.assertEqual(calls, ["refund"])
        event = self.events()[0]
        self.assertEqual((event["decision"], event["reason_code"], event["outcome"]), ("allow", "explicit_allow", "succeeded"))
        self.assertEqual(event["executed"], 1)

    def test_deny_blocks_before_tool_side_effect(self):
        calls = []
        guard = ToolGuard(ToolPolicy("p1", denied_tools={"delete"}), db_path=self.db)
        wrapped = guard.wrap("delete", lambda target: calls.append(target))
        with self.assertRaises(ToolDenied):
            wrapped("production-data")
        self.assertEqual(calls, [])
        event = self.events()[0]
        self.assertEqual(event["outcome"], "blocked")
        self.assertEqual(event["executed"], 0)

    def test_approval_binds_tool_and_arguments_and_is_one_use(self):
        calls = []
        guard = ToolGuard(ToolPolicy("p1", approval_required_tools={"publish"}), db_path=self.db)
        wrapped = guard.wrap("publish", lambda target: calls.append(target) or "published")
        with self.assertRaises(ApprovalRequiredError) as caught:
            wrapped("release-a")
        request = caught.exception.request
        approval = guard.approvals.issue(request)
        with guard.approval_context(approval):
            with self.assertRaises(InvalidApprovalError):
                wrapped("release-b")
            self.assertEqual(wrapped("release-a"), "published")
            with self.assertRaises(InvalidApprovalError):
                wrapped("release-a")
        self.assertEqual(calls, ["release-a"])
        records = self.events()
        self.assertEqual(records[0]["outcome"], "awaiting_approval")
        self.assertTrue(any(row["approval_supplied"] == 1 and row["outcome"] == "succeeded" for row in records))
        self.assertNotIn(approval._token, repr(records))
        self.assertNotIn("release-a", repr(records))

    def test_expired_approval_is_rejected(self):
        from unittest.mock import patch

        guard = ToolGuard(ToolPolicy("p1", approval_required_tools={"publish"}), db_path=self.db)
        wrapped = guard.wrap("publish", lambda item: item)
        with self.assertRaises(ApprovalRequiredError) as caught:
            wrapped("item-a")
        with patch("runflect.policy.time.monotonic", side_effect=[10.0, 12.0]):
            approval = guard.approvals.issue(caught.exception.request, expires_in=1.0)
            with self.assertRaises(InvalidApprovalError):
                with guard.approval_context(approval):
                    wrapped("item-a")

    def test_concurrent_consumption_of_one_grant_executes_at_most_once(self):
        guard = ToolGuard(ToolPolicy("p1", approval_required_tools={"publish"}), db_path=self.db)
        calls = []
        wrapped = guard.wrap("publish", lambda: calls.append("ran") or "ok")
        with self.assertRaises(ApprovalRequiredError) as caught:
            wrapped()
        grant = guard.approvals.issue(caught.exception.request)
        import threading

        barrier = threading.Barrier(2)
        after_audit = threading.Barrier(2)
        record_before = guard._record_before

        def record_then_wait(*args, **kwargs):
            event_id = record_before(*args, **kwargs)
            after_audit.wait(timeout=5)
            return event_id

        def invoke():
            barrier.wait()
            with guard.approval_context(grant):
                try:
                    return wrapped()
                except InvalidApprovalError:
                    return "rejected"

        with patch.object(guard, "_record_before", side_effect=record_then_wait):
            with ThreadPoolExecutor(max_workers=2) as pool:
                results = list(pool.map(lambda _: invoke(), range(2)))
        self.assertEqual(results.count("ok"), 1)
        self.assertEqual(results.count("rejected"), 1)
        self.assertEqual(calls, ["ran"])
        with self.assertRaises(InvalidApprovalError):
            with guard.approval_context(grant):
                wrapped()

    def test_approval_binds_policy_revision_tool_and_arguments(self):
        guard = ToolGuard(ToolPolicy("p1", version="1", approval_required_tools={"publish", "archive"}), db_path=self.db)
        publish = guard.wrap("publish", lambda item: item)
        with self.assertRaises(ApprovalRequiredError) as caught:
            publish("release-a")
        grant = guard.approvals.issue(caught.exception.request)
        guard.policy = ToolPolicy("p1", version="2", approval_required_tools={"publish", "archive"})
        with guard.approval_context(grant):
            with self.assertRaises(InvalidApprovalError):
                publish("release-a")
            with self.assertRaises(InvalidApprovalError):
                guard.wrap("archive", lambda item: item)("release-a")
            with self.assertRaises(InvalidApprovalError):
                publish("release-b")

    def test_approval_audit_failure_does_not_consume_grant(self):
        guard = ToolGuard(ToolPolicy("p1", approval_required_tools={"publish"}), db_path=self.db)
        calls = []
        wrapped = guard.wrap("publish", lambda: calls.append("ran"))
        with self.assertRaises(ApprovalRequiredError) as caught:
            wrapped()
        grant = guard.approvals.issue(caught.exception.request)
        with patch("runflect.policy.storage.connection", side_effect=OSError("database unavailable")):
            with self.assertRaises(AuditWriteError):
                with guard.approval_context(grant):
                    wrapped()
        self.assertEqual(calls, [])
        with guard.approval_context(grant):
            wrapped()
        self.assertEqual(calls, ["ran"])

    def test_concurrent_policy_activation_keeps_guard_snapshot_for_inflight_call(self):
        from runflect.policy_files import PolicyStore, parse_policy_document

        store = PolicyStore(self.db)
        first = parse_policy_document({
            "policy_id": "p", "version": "1", "default_deny": True,
            "allowed_tools": ["work"], "denied_tools": [], "approval_required_tools": [],
        })
        second = parse_policy_document({
            "policy_id": "p", "version": "2", "default_deny": True,
            "allowed_tools": [], "denied_tools": ["work"], "approval_required_tools": [],
        })
        store.import_document(first)
        store.import_document(second)
        store.activate("p", "1")
        guard = ToolGuard(store.load_active("p"), db_path=self.db)
        started = __import__("threading").Event()
        release = __import__("threading").Event()
        calls = []

        def work():
            started.set()
            release.wait(timeout=5)
            calls.append("ran")

        wrapped = guard.wrap("work", work)
        with ThreadPoolExecutor(max_workers=2) as pool:
            execution = pool.submit(wrapped)
            self.assertTrue(started.wait(timeout=5))
            store.activate("p", "2")
            release.set()
            execution.result(timeout=5)
        self.assertEqual(calls, ["ran"])
        self.assertEqual(self.events()[0]["policy_version"], "1")
        self.assertEqual(store.load_active("p").version, "2")

    def test_concurrent_audit_writes_share_database_without_lost_decisions(self):
        guard = ToolGuard(ToolPolicy("p", allowed_tools={"work"}), db_path=self.db)
        wrapped = guard.wrap("work", lambda value: value)
        with ThreadPoolExecutor(max_workers=8) as pool:
            self.assertEqual(sorted(pool.map(wrapped, range(24))), list(range(24)))
        rows = self.events()
        self.assertEqual(len(rows), 24)
        self.assertTrue(all(row["outcome"] == "succeeded" and row["executed"] == 1 for row in rows))

    def test_unknown_tool_default_modes_and_precedence(self):
        default_deny = ToolGuard(ToolPolicy("strict"), db_path=self.db)
        with self.assertRaises(ToolDenied):
            default_deny.wrap("unknown", lambda: self.fail("must not execute"))()
        permissive = ToolGuard(ToolPolicy("permissive", default_deny=False), db_path=self.db)
        self.assertEqual(permissive.wrap("unknown", lambda: "ok")(), "ok")
        compatibility = ToolGuard.compatibility(db_path=self.db)
        self.assertEqual(compatibility.wrap("legacy", lambda: "ok")(), "ok")
        precedence = ToolGuard(
            ToolPolicy(
                "conflict", allowed_tools={"x"}, approval_required_tools={"x"}, denied_tools={"x"}
            ),
            db_path=self.db,
        )
        with self.assertRaises(ToolDenied):
            precedence.wrap("x", lambda: self.fail("explicit deny wins"))()
        approval_precedence = ToolGuard(
            ToolPolicy("approve-first", allowed_tools={"review"}, approval_required_tools={"review"}),
            db_path=self.db,
        )
        with self.assertRaises(ApprovalRequiredError):
            approval_precedence.wrap("review", lambda: self.fail("approval must be requested"))()
        reasons = [row["reason_code"] for row in self.events()]
        self.assertIn("default_deny", reasons)
        self.assertIn("default_allow", reasons)
        self.assertIn("policy_not_configured", reasons)
        self.assertIn("explicit_deny", reasons)

    def test_invalid_policy_and_policy_evaluation_error_fail_closed(self):
        with self.assertRaises(PolicyConfigurationError):
            ToolPolicy("", allowed_tools={"tool"})
        with self.assertRaises(PolicyConfigurationError):
            ToolGuard()
        with self.assertRaises(PolicyConfigurationError):
            ToolGuard(ToolPolicy("p"), compatibility_mode=True)

        class BrokenPolicy(ToolPolicy):
            def evaluate(self, tool_name):
                raise RuntimeError("private evaluation detail")

        calls = []
        guard = ToolGuard(BrokenPolicy("broken"), db_path=self.db)
        with self.assertRaises(PolicyEvaluationError):
            guard.wrap("protected", lambda: calls.append("ran"))()
        self.assertEqual(calls, [])
        event = self.events()[0]
        self.assertEqual((event["reason_code"], event["outcome"], event["executed"]), ("policy_evaluation_error", "policy_error", 0))
        self.assertNotIn("private evaluation detail", repr(event))

    def test_audit_write_failure_blocks_an_allowed_tool(self):
        calls = []
        guard = ToolGuard(ToolPolicy("p", allowed_tools={"protected"}), db_path=self.db)
        with patch("runflect.policy.storage.connection", side_effect=OSError("disk unavailable")):
            with self.assertRaises(AuditWriteError):
                guard.wrap("protected", lambda: calls.append("ran"))()
        with patch("runflect.policy.storage.connection", side_effect=sqlite3.OperationalError("database is locked")):
            with self.assertRaises(AuditWriteError):
                guard.wrap("protected", lambda: calls.append("ran"))()
        self.assertEqual(calls, [])

    def test_preexecution_audit_row_must_survive_database_triggers(self):
        with storage.connection(self.db) as connection:
            connection.execute(
                """CREATE TRIGGER remove_new_policy_event AFTER INSERT ON policy_events
                   BEGIN DELETE FROM policy_events WHERE event_id=NEW.event_id; END"""
            )
        calls = []
        guard = ToolGuard(ToolPolicy("p", allowed_tools={"protected"}), db_path=self.db)
        with self.assertRaises(AuditWriteError):
            guard.wrap("protected", lambda: calls.append("ran"))()
        self.assertEqual(calls, [])
        self.assertEqual(self.events(), [])

    def test_missing_final_audit_row_withholds_success_result(self):
        calls = []

        def deletes_its_audit_row():
            connection = sqlite3.connect(self.db)
            try:
                connection.execute("DELETE FROM policy_events")
                connection.commit()
            finally:
                connection.close()
            calls.append("side effect")
            return "must not be returned"

        guard = ToolGuard(ToolPolicy("p", allowed_tools={"protected"}), db_path=self.db)
        with self.assertRaises(AuditWriteError):
            guard.wrap("protected", deletes_its_audit_row)()
        self.assertEqual(calls, ["side effect"])
        self.assertEqual(self.events(), [])

    def test_tool_exception_propagates_and_final_outcome_is_recorded(self):
        guard = ToolGuard(ToolPolicy("p", allowed_tools={"raises"}), db_path=self.db)

        def broken():
            raise LookupError("tool failed")

        with self.assertRaisesRegex(LookupError, "tool failed"):
            guard.wrap("raises", broken)()
        event = self.events()[0]
        self.assertEqual((event["executed"], event["outcome"], event["error_type"]), (1, "failed", "LookupError"))

    def test_async_and_concurrent_calls_are_independent(self):
        guard = ToolGuard(ToolPolicy("p", allowed_tools={"work"}), db_path=self.db)

        async def work(value):
            await asyncio.sleep(0)
            return value

        wrapped = guard.wrap("work", work)

        async def invoke_all():
            return await asyncio.gather(wrapped("a"), wrapped("b"))

        self.assertEqual(asyncio.run(invoke_all()), ["a", "b"])
        events = self.events()
        self.assertEqual(len(events), 2)
        self.assertEqual({event["request_digest"] for event in events}.__len__(), 2)
        self.assertTrue(all(event["outcome"] == "succeeded" for event in events))

    def test_async_cancellation_is_audited(self):
        guard = ToolGuard(ToolPolicy("p", allowed_tools={"wait"}), db_path=self.db)
        started = asyncio.Event()

        async def wait_for_cancel():
            started.set()
            await asyncio.sleep(30)

        wrapped = guard.wrap("wait", wait_for_cancel)

        async def cancel():
            task = asyncio.create_task(wrapped())
            await started.wait()
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task

        asyncio.run(cancel())
        event = self.events()[0]
        self.assertEqual((event["executed"], event["outcome"], event["error_type"]), (1, "cancelled", "CancelledError"))


if __name__ == "__main__":
    unittest.main()
