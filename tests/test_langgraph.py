import contextlib
import asyncio
import importlib.util
import io
import json
import sqlite3
import tempfile
import unittest
import uuid
from pathlib import Path
from types import SimpleNamespace

from runflect import run
from runflect.cli import main as cli_main

HAS_LANGGRAPH = importlib.util.find_spec("langgraph") is not None

if HAS_LANGGRAPH:
    from langchain_core.tools import tool
    from langchain_core.runnables import RunnableConfig
    from langchain_core.language_models.fake_chat_models import FakeListChatModel
    from langgraph.graph import END, START, StateGraph
    from runflect.integrations.langgraph import (
        AsyncLangGraphCallbackHandler,
        LangGraphCallbackHandler,
        ainvoke,
        invoke,
        protect_tool,
    )
    from runflect.policy import ApprovalRequiredError, ToolDenied, ToolGuard, ToolPolicy
    from typing import TypedDict


@unittest.skipUnless(HAS_LANGGRAPH, "install the optional runflect[langgraph] extra")
class LangGraphIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.db = Path(self.tempdir.name) / "langgraph.sqlite3"

    def tearDown(self):
        self.tempdir.cleanup()

    @staticmethod
    def build_graph():
        class State(TypedDict, total=False):
            request: str
            nested: dict
            result: str
            answer: str

        @tool
        def local_lookup(query: str, credential: str) -> str:
            """Return a deterministic local fixture result."""
            del credential
            return f"result:{query}"

        def prepare(state):
            return {"request": state["request"]}

        def tool_node(state, config: RunnableConfig):
            if state["request"] == "fail":
                raise ValueError("fixture failure with private-marker")
            result = local_lookup.invoke(
                {"query": state["request"], "credential": "tool-secret-marker"},
                config=config,
            )
            return {"result": result}

        def finish(state):
            return {"answer": state["result"]}

        builder = StateGraph(State)
        builder.add_node("prepare", prepare)
        builder.add_node("lookup", tool_node)
        builder.add_node("finish", finish)
        builder.add_edge(START, "prepare")
        builder.add_edge("prepare", "lookup")
        builder.add_edge("lookup", "finish")
        builder.add_edge("finish", END)
        return builder.compile()

    def db_rows(self, sql, params=()):
        connection = sqlite3.connect(self.db)
        try:
            connection.row_factory = sqlite3.Row
            return connection.execute(sql, params).fetchall()
        finally:
            connection.close()

    def test_success_records_nodes_tool_parentage_and_cli_trace(self):
        result = invoke(
            self.build_graph(),
            {"request": "refunds"},
            name="successful-graph",
            db_path=self.db,
        )
        self.assertEqual(result.output["answer"], "result:refunds")
        run_row = self.db_rows("SELECT * FROM runs WHERE run_id=?", (result.run_id,))[0]
        self.assertEqual(run_row["status"], "ok")
        spans = self.db_rows("SELECT * FROM spans WHERE run_id=?", (result.run_id,))
        by_name = {row["name"]: row for row in spans}
        self.assertIn("node:prepare", by_name)
        self.assertIn("node:lookup", by_name)
        self.assertIn("node:finish", by_name)
        tools = [row for row in spans if row["name"].startswith("tool:")]
        self.assertEqual(len(tools), 1)
        self.assertEqual(tools[0]["parent_span_id"], by_name["node:lookup"]["span_id"])
        roots = [row for row in spans if row["parent_span_id"] is None]
        self.assertEqual(len(roots), 1)
        self.assertTrue(roots[0]["name"].startswith("chain:"))
        self.assertTrue(
            all(row["parent_span_id"] is not None for row in spans if row not in roots)
        )

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(cli_main(["show", result.run_id, "--db", str(self.db)]), 0)
        self.assertIn("node:lookup", output.getvalue())
        self.assertIn("tool:local_lookup", output.getvalue())
        self.assertIn('"framework.name": "langgraph"', output.getvalue())
        lookup_attrs = json.loads(by_name["node:lookup"]["attributes_json"])
        self.assertEqual(lookup_attrs["operation.type"], "node")
        self.assertEqual(lookup_attrs["node.name"], "lookup")
        self.assertTrue(lookup_attrs["framework.version"])
        tool_attrs = json.loads(tools[0]["attributes_json"])
        self.assertEqual(tool_attrs["tool.name"], "local_lookup")
        self.assertNotIn("tool.call_id", tool_attrs)

    def test_failure_marks_run_and_callback_span_without_persisting_error_text(self):
        with self.assertRaisesRegex(ValueError, "fixture failure"):
            invoke(
                self.build_graph(),
                {"request": "fail"},
                name="failed-graph",
                db_path=self.db,
            )
        run_row = self.db_rows("SELECT * FROM runs WHERE name='failed-graph'")[0]
        self.assertEqual(run_row["status"], "error")
        failed = self.db_rows(
            "SELECT * FROM spans WHERE run_id=? AND status='error'", (run_row["run_id"],)
        )
        self.assertTrue(failed)
        self.assertIn("ValueError", {row["error_type"] for row in failed})
        self.assertNotIn("private-marker", repr([dict(row) for row in failed]))
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(cli_main(["show", run_row["run_id"], "--db", str(self.db)]), 0)
        self.assertIn("ValueError", output.getvalue())
        self.assertNotIn("ValueError: None", output.getvalue())

    def test_opt_in_payload_capture_redacts_nested_and_tool_credentials(self):
        result = invoke(
            self.build_graph(),
            {
                "request": "refunds",
                "nested": {"headers": {"authorization": "outer-secret-marker"}},
            },
            name="redaction-graph",
            db_path=self.db,
            capture_inputs=True,
            capture_outputs=True,
        )
        spans = self.db_rows("SELECT * FROM spans WHERE run_id=?", (result.run_id,))
        payload = repr([dict(row) for row in spans])
        self.assertIn("[REDACTED]", payload)
        self.assertNotIn("outer-secret-marker", payload)
        self.assertNotIn("tool-secret-marker", payload)

    def test_payloads_are_omitted_by_default(self):
        result = invoke(self.build_graph(), {"request": "refunds"}, db_path=self.db)
        spans = self.db_rows("SELECT input_json,output_json FROM spans WHERE run_id=?", (result.run_id,))
        self.assertTrue(spans)
        self.assertTrue(all(row["input_json"] is None and row["output_json"] is None for row in spans))

    def test_duplicate_callback_lifecycle_emits_one_span(self):
        with run("duplicate-test", self.db, capture_error_messages=False) as execution:
            with execution.span("root") as root:
                handler = LangGraphCallbackHandler(
                    execution,
                    root.span_id,
                    capture_inputs=True,
                    capture_outputs=True,
                )
                callback_id = uuid.uuid4()
                handler.on_chain_start(
                    {"name": "duplicate"}, {"nested": {"api_key": "hidden"}}, run_id=callback_id
                )
                handler.on_chain_start(
                    {"name": "duplicate"}, {"nested": {"api_key": "hidden"}}, run_id=callback_id
                )
                handler.on_chain_end({"ok": True}, run_id=callback_id)
                handler.on_chain_end({"ok": True}, run_id=callback_id)
        spans = self.db_rows("SELECT * FROM spans WHERE run_id=?", (execution.run_id,))
        self.assertEqual(sum(row["name"] == "chain:duplicate" for row in spans), 1)
        captured = next(row for row in spans if row["name"] == "chain:duplicate")
        self.assertEqual(json.loads(captured["input_json"])["nested"]["api_key"], "[REDACTED]")

    def test_malformed_callback_metadata_and_typed_call_id_are_bounded(self):
        with run("metadata-test", self.db, capture_error_messages=False) as execution:
            handler = LangGraphCallbackHandler(execution, None, capture_inputs=False, capture_outputs=False)
            callback_id = uuid.uuid4()
            handler.on_chain_start(["unexpected"], {"prompt": "raw"}, run_id=callback_id, metadata=["bad"])
            handler.on_chain_end({"ok": True}, run_id=callback_id)
            tool_id = uuid.uuid4()
            handler.on_tool_start(
                {"name": "lookup"}, "ignored", run_id=tool_id,
                tool_call_id="call-123", inputs={"api_key": "secret"},
            )
            handler.on_tool_end("done", run_id=tool_id)
        rows = self.db_rows("SELECT * FROM spans WHERE run_id=?", (execution.run_id,))
        chain = next(row for row in rows if row["name"] == "chain:unnamed")
        self.assertIsNone(chain["input_json"])
        self.assertNotIn("model.name", json.loads(chain["attributes_json"]))
        tool_row = next(row for row in rows if row["name"] == "tool:lookup")
        tool_attrs = json.loads(tool_row["attributes_json"])
        self.assertEqual(tool_attrs["tool.call_id"], "call-123")
        self.assertNotIn("secret", repr(tool_attrs))

    def test_chat_model_callback_records_explicit_usage_without_prompts_or_outputs(self):
        prompt = "PRIVATE_MODEL_PROMPT_SENTINEL"
        response_text = "PRIVATE_MODEL_RESPONSE_SENTINEL"
        with run("model-callback", self.db) as execution:
            with execution.span("root") as root:
                handler = LangGraphCallbackHandler(
                    execution, root.span_id, capture_inputs=False, capture_outputs=False
                )
                callback_id = uuid.uuid4()
                handler.on_chat_model_start(
                    {"name": "FixtureChatModel"}, [[{"role": "user", "content": prompt}]],
                    run_id=callback_id, invocation_params={"model": "fixture-model", "provider": "fixture-provider"},
                )
                response = SimpleNamespace(
                    generations=[[SimpleNamespace(message=SimpleNamespace(
                        content=response_text,
                        usage_metadata={"input_tokens": 11, "output_tokens": 7, "total_tokens": 18},
                    ))]],
                    llm_output=None,
                )
                handler.on_llm_end(response, run_id=callback_id)
        model_row = self.db_rows(
            "SELECT * FROM spans WHERE run_id=? AND name='model:FixtureChatModel'", (execution.run_id,)
        )[0]
        self.assertEqual(model_row["parent_span_id"], root.span_id)
        self.assertIsNone(model_row["input_json"])
        self.assertIsNone(model_row["output_json"])
        attrs = json.loads(model_row["attributes_json"])
        self.assertEqual(attrs["operation.type"], "model")
        self.assertEqual(attrs["model.name"], "fixture-model")
        self.assertEqual(attrs["model.provider"], "fixture-provider")
        self.assertEqual(attrs["gen_ai.usage.input_tokens"], 11)
        self.assertEqual(attrs["gen_ai.usage.output_tokens"], 7)
        self.assertEqual(attrs["gen_ai.usage.total_tokens"], 18)
        self.assertNotIn(prompt, repr(dict(model_row)))
        self.assertNotIn(response_text, repr(dict(model_row)))

    def test_real_langchain_model_callback_records_offline_chat_model_span(self):
        prompt = "PRIVATE_PROMPT_SENTINEL"
        with run("model-invoke", self.db) as execution:
            handler = LangGraphCallbackHandler(execution, None, capture_inputs=False, capture_outputs=False)
            model = FakeListChatModel(responses=["fixture answer"])
            response = model.invoke(prompt, config={"callbacks": [handler]})
            self.assertEqual(response.content, "fixture answer")
        models = self.db_rows("SELECT * FROM spans WHERE run_id=? AND name LIKE 'model:%'", (execution.run_id,))
        self.assertEqual(len(models), 1)
        attrs = json.loads(models[0]["attributes_json"])
        self.assertEqual(attrs["operation.type"], "model")
        self.assertIsNone(models[0]["input_json"])
        self.assertIsNone(models[0]["output_json"])
        self.assertNotIn(prompt, repr(dict(models[0])))

    def test_model_inside_graph_is_a_child_of_its_node_span(self):
        class State(TypedDict, total=False):
            prompt: str
            answer: str

        model = FakeListChatModel(responses=["fixture answer"])

        def call_model(state, config: RunnableConfig):
            response = model.invoke(state["prompt"], config=config)
            return {"answer": response.content}

        builder = StateGraph(State)
        builder.add_node("model_step", call_model)
        builder.add_edge(START, "model_step")
        builder.add_edge("model_step", END)
        result = invoke(
            builder.compile(), {"prompt": "PRIVATE_NESTED_MODEL_PROMPT"}, db_path=self.db
        )

        self.assertEqual(result.output["answer"], "fixture answer")
        rows = self.db_rows("SELECT * FROM spans WHERE run_id=?", (result.run_id,))
        node = next(row for row in rows if row["name"] == "node:model_step")
        model_span = next(row for row in rows if row["name"] == "model:FakeListChatModel")
        self.assertEqual(model_span["parent_span_id"], node["span_id"])
        self.assertEqual(json.loads(model_span["attributes_json"])["operation.type"], "model")
        self.assertIsNone(model_span["input_json"])
        self.assertIsNone(model_span["output_json"])
        self.assertNotIn("PRIVATE_NESTED_MODEL_PROMPT", repr(dict(model_span)))

    def test_async_model_inside_graph_is_a_child_of_its_node_span(self):
        class State(TypedDict, total=False):
            prompt: str
            answer: str

        model = FakeListChatModel(responses=["async fixture answer"])

        async def call_model(state, config: RunnableConfig):
            response = await model.ainvoke(state["prompt"], config=config)
            return {"answer": response.content}

        builder = StateGraph(State)
        builder.add_node("async_model_step", call_model)
        builder.add_edge(START, "async_model_step")
        builder.add_edge("async_model_step", END)
        result = asyncio.run(ainvoke(
            builder.compile(), {"prompt": "PRIVATE_ASYNC_NESTED_MODEL_PROMPT"}, db_path=self.db
        ))

        self.assertEqual(result.output["answer"], "async fixture answer")
        rows = self.db_rows("SELECT * FROM spans WHERE run_id=?", (result.run_id,))
        node = next(row for row in rows if row["name"] == "node:async_model_step")
        model_span = next(row for row in rows if row["name"] == "model:FakeListChatModel")
        self.assertEqual(model_span["parent_span_id"], node["span_id"])
        self.assertEqual(json.loads(model_span["attributes_json"])["operation.type"], "model")
        self.assertIsNone(model_span["input_json"])
        self.assertIsNone(model_span["output_json"])
        self.assertNotIn("PRIVATE_ASYNC_NESTED_MODEL_PROMPT", repr(dict(model_span)))

    def test_model_callback_drops_malformed_usage_values(self):
        with run("model-usage-invalid", self.db) as execution:
            handler = LangGraphCallbackHandler(execution, None, capture_inputs=False, capture_outputs=False)
            callback_id = uuid.uuid4()
            handler.on_llm_start(
                {"name": "FixtureLLM"}, ["not persisted"], run_id=callback_id,
                invocation_params={"model": "fixture-model"},
            )
            response = SimpleNamespace(
                generations=[[SimpleNamespace(message=SimpleNamespace(usage_metadata={
                    "input_tokens": True, "output_tokens": -1, "total_tokens": "unknown",
                }))]],
                llm_output=None,
            )
            handler.on_llm_end(response, run_id=callback_id)
        row = self.db_rows("SELECT * FROM spans WHERE name='model:FixtureLLM'")[0]
        self.assertEqual(json.loads(row["attributes_json"])["model.name"], "fixture-model")
        for key in ("gen_ai.usage.input_tokens", "gen_ai.usage.output_tokens", "gen_ai.usage.total_tokens"):
            self.assertNotIn(key, json.loads(row["attributes_json"]))
        self.assertIsNone(row["input_json"])

    def test_async_model_callbacks_record_usage_without_payload(self):
        async def record():
            async with run("async-model-callback", self.db) as execution:
                handler = AsyncLangGraphCallbackHandler(
                    execution, None, capture_inputs=False, capture_outputs=False
                )
                callback_id = uuid.uuid4()
                await handler.on_chat_model_start(
                    {"name": "FixtureAsyncChatModel"}, [[{"content": "PRIVATE_ASYNC_PROMPT"}]],
                    run_id=callback_id, invocation_params={"model": "fixture-async"},
                )
                response = SimpleNamespace(
                    generations=[[SimpleNamespace(message=SimpleNamespace(
                        usage_metadata={"input_tokens": 3, "output_tokens": 2, "total_tokens": 5},
                    ))]],
                    llm_output=None,
                )
                await handler.on_llm_end(response, run_id=callback_id)
                return execution.run_id

        run_id = asyncio.run(record())
        row = self.db_rows("SELECT * FROM spans WHERE run_id=? AND name='model:FixtureAsyncChatModel'", (run_id,))[0]
        attributes = json.loads(row["attributes_json"])
        self.assertEqual(attributes["gen_ai.usage.total_tokens"], 5)
        self.assertIsNone(row["input_json"])
        self.assertIsNone(row["output_json"])
        self.assertNotIn("PRIVATE_ASYNC_PROMPT", repr(dict(row)))

    def test_async_duplicate_callback_lifecycle_emits_one_span(self):
        async def record():
            async with run("async-duplicate-test", self.db, capture_error_messages=False) as execution:
                handler = AsyncLangGraphCallbackHandler(
                    execution, None, capture_inputs=False, capture_outputs=False
                )
                callback_id = uuid.uuid4()
                await handler.on_chain_start({"name": "duplicate"}, {}, run_id=callback_id)
                await handler.on_chain_start({"name": "duplicate"}, {}, run_id=callback_id)
                await handler.on_chain_end({"ok": True}, run_id=callback_id)
                await handler.on_chain_end({"ok": True}, run_id=callback_id)

        asyncio.run(record())
        rows = self.db_rows("SELECT * FROM spans WHERE name='chain:duplicate'")
        self.assertEqual(len(rows), 1)

    @staticmethod
    def build_async_graph(*, fail=False, wait_event=None):
        class State(TypedDict, total=False):
            value: str

        async def step(state):
            await asyncio.sleep(0)
            if wait_event is not None:
                wait_event.set()
                await asyncio.sleep(30)
            if fail:
                raise LookupError("async failure private-marker")
            return {"value": state["value"] + "!"}

        builder = StateGraph(State)
        builder.add_node("async_step", step)
        builder.add_edge(START, "async_step")
        builder.add_edge("async_step", END)
        return builder.compile()

    def test_async_success_records_typed_trace_and_cli_inspection(self):
        result = asyncio.run(ainvoke(self.build_async_graph(), {"value": "ok"}, db_path=self.db))
        self.assertEqual(result.output["value"], "ok!")
        run_row = self.db_rows("SELECT * FROM runs WHERE run_id=?", (result.run_id,))[0]
        self.assertEqual(run_row["status"], "ok")
        spans = self.db_rows("SELECT * FROM spans WHERE run_id=?", (result.run_id,))
        node = next(row for row in spans if row["name"] == "node:async_step")
        attrs = json.loads(node["attributes_json"])
        self.assertEqual(attrs["execution.status"], "ok")
        self.assertEqual(attrs["operation.type"], "node")
        self.assertIsNone(node["input_json"])
        self.assertIsNone(node["output_json"])
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(cli_main(["show", result.run_id, "--db", str(self.db)]), 0)
        self.assertIn("node:async_step", output.getvalue())
        self.assertIn('"execution.status": "ok"', output.getvalue())

    def test_async_failure_and_cancellation_are_persisted(self):
        with self.assertRaisesRegex(LookupError, "async failure"):
            asyncio.run(ainvoke(self.build_async_graph(fail=True), {"value": "bad"}, db_path=self.db))
        failed = self.db_rows("SELECT * FROM runs WHERE name='langgraph'")[0]
        self.assertEqual(failed["status"], "error")
        error_spans = self.db_rows("SELECT * FROM spans WHERE run_id=? AND status='error'", (failed["run_id"],))
        self.assertTrue(error_spans)
        self.assertIn("LookupError", repr([dict(row) for row in error_spans]))
        self.assertNotIn("private-marker", repr([dict(row) for row in error_spans]))
        self.assertTrue(any(json.loads(row["attributes_json"])["execution.status"] == "error" for row in error_spans))

        async def cancel_run():
            started = asyncio.Event()
            task = asyncio.create_task(ainvoke(self.build_async_graph(wait_event=started), {"value": "wait"}, db_path=self.db))
            await started.wait()
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task

        asyncio.run(cancel_run())
        cancelled = self.db_rows("SELECT * FROM runs WHERE status='cancelled'")
        self.assertEqual(len(cancelled), 1)
        spans = self.db_rows("SELECT * FROM spans WHERE run_id=?", (cancelled[0]["run_id"],))
        self.assertTrue(spans)
        self.assertTrue(all(row["status"] == "cancelled" for row in spans))
        self.assertTrue(all(json.loads(row["attributes_json"])["execution.status"] == "cancelled" for row in spans))

    def test_concurrent_async_invocations_have_independent_roots_and_children(self):
        async def invoke_both():
            graph = self.build_async_graph()
            return await asyncio.gather(
                ainvoke(graph, {"value": "left"}, db_path=self.db),
                ainvoke(graph, {"value": "right"}, db_path=self.db),
            )

        results = asyncio.run(invoke_both())
        self.assertEqual(len({result.run_id for result in results}), 2)
        for result in results:
            rows = self.db_rows("SELECT * FROM spans WHERE run_id=?", (result.run_id,))
            roots = [row for row in rows if row["parent_span_id"] is None]
            node = next(row for row in rows if row["name"] == "node:async_step")
            self.assertEqual(len(roots), 1)
            self.assertEqual(node["parent_span_id"], roots[0]["span_id"])

    def test_nested_async_graphs_keep_callback_parentage(self):
        inner = self.build_async_graph()

        class OuterState(TypedDict, total=False):
            value: str

        async def nested(state, config: RunnableConfig):
            result = await inner.ainvoke(state, config=config)
            return result

        builder = StateGraph(OuterState)
        builder.add_node("nested", nested)
        builder.add_edge(START, "nested")
        builder.add_edge("nested", END)
        result = asyncio.run(ainvoke(builder.compile(), {"value": "nested"}, db_path=self.db))
        self.assertEqual(result.output["value"], "nested!")
        rows = self.db_rows("SELECT * FROM spans WHERE run_id=?", (result.run_id,))
        outer_node = next(row for row in rows if row["name"] == "node:nested")
        inner_node = next(row for row in rows if row["name"] == "node:async_step")
        by_id = {row["span_id"]: row for row in rows}
        parent_ids = []
        parent_id = inner_node["parent_span_id"]
        while parent_id in by_id:
            parent_ids.append(parent_id)
            parent_id = by_id[parent_id]["parent_span_id"]
        self.assertIn(outer_node["span_id"], parent_ids)

    def test_langgraph_wrapper_blocks_tool_before_side_effect_and_audits_run(self):
        side_effects = []
        guard = ToolGuard(ToolPolicy("graph-policy", denied_tools={"delete_record"}), db_path=self.db)

        def delete_record(target: str) -> str:
            """Delete one deterministic test record."""
            side_effects.append(target)
            return "deleted"

        protected = tool(protect_tool("delete_record", delete_record, guard))

        class State(TypedDict, total=False):
            target: str

        def invoke_tool(state, config: RunnableConfig):
            return {"target": protected.invoke({"target": state["target"]}, config=config)}

        builder = StateGraph(State)
        builder.add_node("delete", invoke_tool)
        builder.add_edge(START, "delete")
        builder.add_edge("delete", END)
        with self.assertRaises(ToolDenied):
            invoke(builder.compile(), {"target": "sensitive-record"}, name="policy-denied", db_path=self.db)

        self.assertEqual(side_effects, [])
        run_row = self.db_rows("SELECT * FROM runs WHERE name='policy-denied'")[0]
        event = self.db_rows("SELECT * FROM policy_events WHERE run_id=?", (run_row["run_id"],))[0]
        self.assertEqual((event["decision"], event["reason_code"], event["executed"]), ("deny", "explicit_deny", 0))
        self.assertNotIn("sensitive-record", repr(dict(event)))
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(cli_main(["show", run_row["run_id"], "--db", str(self.db)]), 0)
        self.assertIn("Policy decisions:", output.getvalue())
        self.assertIn("explicit_deny", output.getvalue())

    def test_async_langgraph_wrapper_blocks_tool_before_side_effect(self):
        side_effects = []
        guard = ToolGuard(ToolPolicy("async-policy", denied_tools={"dangerous_async"}), db_path=self.db)

        async def dangerous_async(target: str) -> str:
            """Run one dangerous asynchronous test action."""
            side_effects.append(target)
            return "done"

        protected = tool(protect_tool("dangerous_async", dangerous_async, guard))

        class State(TypedDict, total=False):
            target: str

        async def invoke_tool(state, config: RunnableConfig):
            return {"target": await protected.ainvoke({"target": state["target"]}, config=config)}

        builder = StateGraph(State)
        builder.add_node("dangerous", invoke_tool)
        builder.add_edge(START, "dangerous")
        builder.add_edge("dangerous", END)
        with self.assertRaises(ToolDenied):
            asyncio.run(ainvoke(builder.compile(), {"target": "dangerous-input"}, db_path=self.db))
        self.assertEqual(side_effects, [])
        event = self.db_rows("SELECT * FROM policy_events WHERE tool_name='dangerous_async'")[0]
        self.assertEqual((event["decision"], event["executed"], event["outcome"]), ("deny", 0, "blocked"))
        run_row = self.db_rows("SELECT run_id FROM runs WHERE name='langgraph'")[0]
        self.assertEqual(event["run_id"], run_row["run_id"])

    def test_langgraph_approval_request_does_not_execute_until_one_use_grant(self):
        effects = []
        guard = ToolGuard(ToolPolicy("approve-policy", approval_required_tools={"publish"}), db_path=self.db)

        def publish(name: str) -> str:
            """Publish a local test fixture."""
            effects.append(name)
            return f"published:{name}"

        protected = tool(protect_tool("publish", publish, guard))

        class State(TypedDict, total=False):
            name: str
            result: str

        def call_tool(state, config: RunnableConfig):
            return {"result": protected.invoke({"name": state["name"]}, config=config)}

        builder = StateGraph(State)
        builder.add_node("publish_node", call_tool)
        builder.add_edge(START, "publish_node")
        builder.add_edge("publish_node", END)
        graph = builder.compile()
        with self.assertRaises(ApprovalRequiredError) as caught:
            invoke(graph, {"name": "preview-1"}, name="approval-pending", db_path=self.db)
        self.assertEqual(effects, [])
        grant = guard.approvals.issue(caught.exception.request)
        with guard.approval_context(grant):
            result = invoke(graph, {"name": "preview-1"}, name="approval-granted", db_path=self.db)
        self.assertEqual(result.output["result"], "published:preview-1")
        self.assertEqual(effects, ["preview-1"])
        pending_run = self.db_rows("SELECT run_id FROM runs WHERE name='approval-pending'")[0]["run_id"]
        pending = self.db_rows("SELECT * FROM policy_events WHERE run_id=?", (pending_run,))[0]
        self.assertEqual((pending["decision"], pending["approval_requested"], pending["executed"]), ("approval_required", 1, 0))
        granted = self.db_rows(
            "SELECT * FROM policy_events WHERE run_id=?", (result.run_id,)
        )[0]
        self.assertEqual((granted["approval_supplied"], granted["executed"], granted["outcome"]), (1, 1, "succeeded"))


if __name__ == "__main__":
    unittest.main()
