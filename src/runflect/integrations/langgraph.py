"""LangGraph callback adapter for Runflect's local run/span recorder.

Importing this module requires the optional ``langgraph`` extra.
"""

from __future__ import annotations

import threading
import asyncio
from dataclasses import dataclass
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Any

try:
    from langchain_core.callbacks import (
        AsyncCallbackHandler,
        BaseCallbackHandler,
        BaseCallbackManager,
    )
except ImportError as error:  # pragma: no cover - exercised in no-extra installs
    raise ImportError(
        "LangGraph tracing requires the optional dependency. Install with: "
        "python -m pip install -e '.[langgraph]' from a source checkout."
    ) from error

from ..recorder import Run, Span, run
from ..policy import ToolGuard, policy_audit_context


@dataclass(frozen=True)
class RecordedGraphRun:
    """Successful graph output plus its Runflect run ID."""

    run_id: str
    output: Any


class _IncompleteCallback(RuntimeError):
    """Marker used when LangGraph starts a callback run without ending it."""


def _framework_version() -> str | None:
    try:
        return version("langgraph")
    except PackageNotFoundError:
        return None


def _model_start_attributes(
    invocation_params: Any, metadata: Any,
) -> dict[str, Any]:
    params = invocation_params if isinstance(invocation_params, dict) else {}
    meta = metadata if isinstance(metadata, dict) else {}
    attributes: dict[str, Any] = {
        "operation.type": "model",
        "framework.name": "langgraph",
        "framework.version": _framework_version(),
    }
    model = params.get("model") or params.get("model_name")
    provider = params.get("provider") or meta.get("provider") or meta.get("ls_provider")
    if isinstance(model, str):
        attributes["model.name"] = model
    if isinstance(provider, str):
        attributes["model.provider"] = provider
    return attributes


def _model_usage_attributes(response: Any) -> dict[str, Any]:
    """Extract only explicit integer usage counters from common LangChain results."""
    llm_output = response.get("llm_output") if isinstance(response, dict) else getattr(response, "llm_output", None)
    usage = llm_output.get("token_usage") if isinstance(llm_output, dict) else None
    if not isinstance(usage, dict):
        generations = response.get("generations") if isinstance(response, dict) else getattr(response, "generations", None)
        usage = None
        if isinstance(generations, (list, tuple)) and generations:
            first_group = generations[0]
            if isinstance(first_group, (list, tuple)) and first_group:
                message = getattr(first_group[0], "message", None)
                candidate = getattr(message, "usage_metadata", None)
                if isinstance(candidate, dict):
                    usage = candidate
    if not isinstance(usage, dict):
        return {}
    attributes: dict[str, Any] = {}
    for target, keys in (
        ("gen_ai.usage.input_tokens", ("input_tokens", "prompt_tokens")),
        ("gen_ai.usage.output_tokens", ("output_tokens", "completion_tokens")),
        ("gen_ai.usage.total_tokens", ("total_tokens",)),
    ):
        value = next((usage[key] for key in keys if key in usage), None)
        if type(value) is int and 0 <= value <= 1_000_000_000_000:
            attributes[target] = value
    return attributes


class _CallbackLifecycle:
    """Translate LangChain runnable lifecycle callbacks into Runflect spans.

    LangGraph nodes and their child runnables report through LangChain's
    documented callback interface. Callback ``run_id`` values deduplicate
    overlapping lifecycle notifications and ``parent_run_id`` links spans.
    """

    raise_error = True
    run_inline = True

    def __init__(
        self,
        execution: Run,
        root_span_id: str | None,
        *,
        capture_inputs: bool,
        capture_outputs: bool,
    ) -> None:
        self.execution = execution
        self.root_span_id = root_span_id
        self.capture_inputs = capture_inputs
        self.capture_outputs = capture_outputs
        self._lock = threading.RLock()
        self._spans: dict[str, Span] = {}
        self._started: set[str] = set()
        self._finished: set[str] = set()

    @staticmethod
    def _identifier(run_id: Any) -> str:
        return str(run_id)

    @staticmethod
    def _name(kind: str, serialized: dict[str, Any] | None, metadata: dict[str, Any] | None) -> str:
        metadata = metadata if isinstance(metadata, dict) else None
        serialized = serialized if isinstance(serialized, dict) else None
        node = metadata.get("langgraph_node") if metadata else None
        if isinstance(node, str) and node:
            return f"node:{node}"
        if serialized:
            name = serialized.get("name")
            if isinstance(name, str) and name:
                return f"{kind}:{name}"
        return f"{kind}:unnamed"

    def _start(
        self,
        kind: str,
        run_id: Any,
        parent_run_id: Any,
        name: str,
        value: Any = None,
        attributes: dict[str, Any] | None = None,
    ) -> None:
        key = self._identifier(run_id)
        with self._lock:
            if key in self._started:
                return
            parent_key = self._identifier(parent_run_id) if parent_run_id is not None else None
            parent = self._spans.get(parent_key) if parent_key else None
            parent_span_id = parent.span_id if parent else self.root_span_id
            span = self.execution.span(
                name if name.startswith(("node:", f"{kind}:")) else f"{kind}:{name}",
                input=value if self.capture_inputs else None,
                parent_span_id=parent_span_id,
                parent_from_context=False,
                attributes=attributes,
            )
            span.start()
            self._spans[key] = span
            self._started.add(key)

    def _finish(self, run_id: Any, *, output: Any = None, error: BaseException | None = None) -> None:
        key = self._identifier(run_id)
        with self._lock:
            if key in self._finished:
                return
            span = self._spans.get(key)
            if span is None:
                return
            if output is not None and self.capture_outputs:
                span.set_output(output)
            span.finish(error, capture_error_message=False)
            self._finished.add(key)

    def finish_open(self, error: BaseException | None = None) -> None:
        """Close callbacks left open by a failed or interrupted graph invocation."""
        with self._lock:
            for key, span in self._spans.items():
                if key not in self._finished:
                    span.finish(
                        error or _IncompleteCallback("LangGraph callback had no terminal event"),
                        capture_error_message=False,
                    )
                    self._finished.add(key)

    def _on_chain_start(
        self,
        serialized: dict[str, Any] | None,
        inputs: Any,
        *,
        run_id: Any,
        parent_run_id: Any = None,
        metadata: dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> None:
        metadata = metadata if isinstance(metadata, dict) else None
        kind = "node" if metadata and isinstance(metadata.get("langgraph_node"), str) else "chain"
        name = self._name(kind, serialized, metadata)
        operation = "workflow" if parent_run_id is None and kind == "chain" else kind
        attributes = {
            "operation.type": operation,
            "framework.name": "langgraph",
            "framework.version": _framework_version(),
        }
        if kind == "node" and isinstance(metadata.get("langgraph_node"), str):
            attributes["node.name"] = metadata["langgraph_node"]
        self._start(kind, run_id, parent_run_id, name, inputs, attributes)

    def _on_chain_end(self, outputs: Any, *, run_id: Any, **kwargs: Any) -> None:
        self._finish(run_id, output=outputs)

    def _on_chain_error(self, error: BaseException, *, run_id: Any, **kwargs: Any) -> None:
        self._finish(run_id, error=error)

    def _on_tool_start(
        self,
        serialized: dict[str, Any] | None,
        input_str: str,
        *,
        run_id: Any,
        parent_run_id: Any = None,
        inputs: dict[str, Any] | None = None,
        metadata: dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> None:
        name = self._name("tool", serialized, None)
        tool_name = serialized.get("name") if isinstance(serialized, dict) else None
        attributes = {
            "operation.type": "tool",
            "framework.name": "langgraph",
            "framework.version": _framework_version(),
            "tool.name": tool_name,
        }
        call_id = kwargs.get("tool_call_id")
        if isinstance(call_id, str):
            attributes["tool.call_id"] = call_id
        self._start(
            "tool", run_id, parent_run_id, name,
            inputs if inputs is not None else {"input": input_str}, attributes,
        )

    def _on_tool_end(self, output: Any, *, run_id: Any, **kwargs: Any) -> None:
        self._finish(run_id, output=output)

    def _on_tool_error(self, error: BaseException, *, run_id: Any, **kwargs: Any) -> None:
        self._finish(run_id, error=error)

    def _on_model_start(
        self, serialized: dict[str, Any] | None, prompts: Any, *, run_id: Any,
        parent_run_id: Any = None, invocation_params: Any = None,
        metadata: dict[str, Any] | None = None, **kwargs: Any,
    ) -> None:
        # A model callback inherits ``langgraph_node`` metadata from its graph
        # node. Keep that as parent context, but name the span from the model
        # callback itself so model work remains distinguishable from the node.
        name = self._name("model", serialized, None)
        self._start(
            "model", run_id, parent_run_id, name, prompts,
            _model_start_attributes(invocation_params, metadata),
        )

    def _on_model_end(self, response: Any, *, run_id: Any, **kwargs: Any) -> None:
        key = self._identifier(run_id)
        with self._lock:
            span = self._spans.get(key)
            if span is not None:
                span.set_attributes(_model_usage_attributes(response))
        self._finish(run_id, output=response)

    def _on_model_error(self, error: BaseException, *, run_id: Any, **kwargs: Any) -> None:
        self._finish(run_id, error=error)


class LangGraphCallbackHandler(_CallbackLifecycle, BaseCallbackHandler):
    """Synchronous LangChain callback adapter."""

    raise_error = True
    run_inline = True

    def on_chain_start(self, serialized, inputs, **kwargs):
        self._on_chain_start(serialized, inputs, **kwargs)

    def on_chain_end(self, outputs, **kwargs):
        self._on_chain_end(outputs, **kwargs)

    def on_chain_error(self, error, **kwargs):
        self._on_chain_error(error, **kwargs)

    def on_tool_start(self, serialized, input_str, **kwargs):
        self._on_tool_start(serialized, input_str, **kwargs)

    def on_tool_end(self, output, **kwargs):
        self._on_tool_end(output, **kwargs)

    def on_tool_error(self, error, **kwargs):
        self._on_tool_error(error, **kwargs)

    def on_llm_start(self, serialized, prompts, **kwargs):
        self._on_model_start(serialized, prompts, **kwargs)

    def on_chat_model_start(self, serialized, messages, **kwargs):
        self._on_model_start(serialized, messages, **kwargs)

    def on_llm_end(self, response, **kwargs):
        self._on_model_end(response, **kwargs)

    def on_llm_error(self, error, **kwargs):
        self._on_model_error(error, **kwargs)


class AsyncLangGraphCallbackHandler(_CallbackLifecycle, AsyncCallbackHandler):
    """Async LangChain callbacks with SQLite work dispatched off the event loop."""

    raise_error = True
    run_inline = True

    async def on_chain_start(self, serialized, inputs, **kwargs):
        await asyncio.to_thread(self._on_chain_start, serialized, inputs, **kwargs)

    async def on_chain_end(self, outputs, **kwargs):
        await asyncio.to_thread(self._on_chain_end, outputs, **kwargs)

    async def on_chain_error(self, error, **kwargs):
        await asyncio.to_thread(self._on_chain_error, error, **kwargs)

    async def on_tool_start(self, serialized, input_str, **kwargs):
        await asyncio.to_thread(self._on_tool_start, serialized, input_str, **kwargs)

    async def on_tool_end(self, output, **kwargs):
        await asyncio.to_thread(self._on_tool_end, output, **kwargs)

    async def on_tool_error(self, error, **kwargs):
        await asyncio.to_thread(self._on_tool_error, error, **kwargs)

    async def on_llm_start(self, serialized, prompts, **kwargs):
        await asyncio.to_thread(self._on_model_start, serialized, prompts, **kwargs)

    async def on_chat_model_start(self, serialized, messages, **kwargs):
        await asyncio.to_thread(self._on_model_start, serialized, messages, **kwargs)

    async def on_llm_end(self, response, **kwargs):
        await asyncio.to_thread(self._on_model_end, response, **kwargs)

    async def on_llm_error(self, error, **kwargs):
        await asyncio.to_thread(self._on_model_error, error, **kwargs)


def _with_handler(config: dict[str, Any] | None, handler: LangGraphCallbackHandler) -> dict[str, Any]:
    updated = dict(config or {})
    callbacks = updated.get("callbacks")
    if callbacks is None:
        updated["callbacks"] = [handler]
    elif isinstance(callbacks, (list, tuple)):
        updated["callbacks"] = [*callbacks, handler]
    elif isinstance(callbacks, BaseCallbackManager):
        manager = callbacks.copy()
        manager.add_handler(handler)
        updated["callbacks"] = manager
    else:
        raise TypeError("config['callbacks'] must be a callback list, callback manager, or None")
    return updated


def _with_async_handler(config: dict[str, Any] | None, handler: AsyncLangGraphCallbackHandler) -> dict[str, Any]:
    return _with_handler(config, handler)


def protect_tool(tool_name: str, function: Any, guard: ToolGuard) -> Any:
    """Wrap a tool implementation before registering it with LangGraph.

    This protects only calls that pass through the returned callable. Callback
    handlers remain observation-only and are not an enforcement boundary.
    """
    if not isinstance(guard, ToolGuard):
        raise TypeError("guard must be a runflect.policy.ToolGuard")
    return guard.wrap(tool_name, function)


def invoke(
    graph: Any,
    inputs: Any,
    *,
    name: str = "langgraph",
    db_path: str | Path | None = None,
    config: dict[str, Any] | None = None,
    capture_inputs: bool = False,
    capture_outputs: bool = False,
    redact: bool = True,
) -> RecordedGraphRun:
    """Invoke a compiled LangGraph graph and persist its callback trace.

    Inputs and outputs are omitted unless explicitly enabled. When enabled,
    Runflect's recursive key-based redaction still applies by default.
    Original callback configuration is retained and the handler is appended.
    """
    with run(name, db_path, redact=redact, capture_error_messages=False) as execution:
        handler = LangGraphCallbackHandler(
            execution,
            root_span_id=None,
            capture_inputs=capture_inputs,
            capture_outputs=capture_outputs,
        )
        try:
            with policy_audit_context(execution):
                output = graph.invoke(inputs, config=_with_handler(config, handler))
        except BaseException as error:
            handler.finish_open(error)
            raise
        else:
            handler.finish_open()
            return RecordedGraphRun(run_id=execution.run_id, output=output)


async def ainvoke(
    graph: Any,
    inputs: Any,
    *,
    name: str = "langgraph",
    db_path: str | Path | None = None,
    config: dict[str, Any] | None = None,
    capture_inputs: bool = False,
    capture_outputs: bool = False,
    redact: bool = True,
) -> RecordedGraphRun:
    """Asynchronously invoke a compiled graph and persist its callback trace.

    SQLite lifecycle and callback writes run in worker threads, while graph execution
    remains on the caller's event loop. Payload capture has the same opt-in behavior
    as :func:`invoke`.
    """
    async with run(name, db_path, redact=redact, capture_error_messages=False) as execution:
        handler = AsyncLangGraphCallbackHandler(
            execution,
            root_span_id=None,
            capture_inputs=capture_inputs,
            capture_outputs=capture_outputs,
        )
        try:
            with policy_audit_context(execution):
                output = await graph.ainvoke(inputs, config=_with_async_handler(config, handler))
        except BaseException as error:
            await asyncio.to_thread(handler.finish_open, error)
            raise
        else:
            await asyncio.to_thread(handler.finish_open)
            return RecordedGraphRun(run_id=execution.run_id, output=output)
