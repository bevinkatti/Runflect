"""Deterministic, framework-independent tool permission and execution boundary."""

from __future__ import annotations

import asyncio
import contextvars
import functools
import hashlib
import inspect
import json
import math
import re
import secrets
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping

from . import storage
from .recorder import Run, default_db_path

_TOOL_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_POLICY_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")


def _valid_tool_name(name: Any) -> bool:
    return isinstance(name, str) and bool(_TOOL_NAME.fullmatch(name))


class PolicyConfigurationError(ValueError):
    """Raised when the policy configuration is invalid or absent without compatibility mode."""


class PolicyEvaluationError(RuntimeError):
    """Raised when a configured policy cannot produce a safe decision."""


class ToolDenied(PermissionError):
    """A tool call was denied before the underlying function was invoked."""

    def __init__(self, decision: "ToolDecision") -> None:
        self.decision = decision
        super().__init__(f"Tool {decision.tool_name!r} denied ({decision.reason_code})")


class ApprovalRequiredError(PermissionError):
    """A tool call requires a separate, explicit approval grant."""

    def __init__(self, request: "ApprovalRequest") -> None:
        self.request = request
        super().__init__(f"Tool {request.tool_name!r} requires approval")


class InvalidApprovalError(PermissionError):
    """An approval is missing, mismatched, expired, or has already been used."""


class AuditWriteError(RuntimeError):
    """A durable policy decision or outcome could not be written."""


@dataclass(frozen=True)
class ToolDecision:
    tool_name: str
    outcome: str
    reason_code: str
    policy_id: str | None
    policy_version: str | None = None


@dataclass(frozen=True)
class ToolPolicy:
    """Explicit tool lists with deterministic precedence: deny, approval, allow, default."""

    policy_id: str
    allowed_tools: frozenset[str] = field(default_factory=frozenset)
    denied_tools: frozenset[str] = field(default_factory=frozenset)
    approval_required_tools: frozenset[str] = field(default_factory=frozenset)
    default_deny: bool = True
    version: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.policy_id, str) or not _POLICY_ID.fullmatch(self.policy_id):
            raise PolicyConfigurationError("policy_id must be a stable identifier of at most 128 characters")
        if not isinstance(self.default_deny, bool):
            raise PolicyConfigurationError("default_deny must be a boolean")
        if self.version is not None and (
            not isinstance(self.version, str) or not _POLICY_ID.fullmatch(self.version)
        ):
            raise PolicyConfigurationError("version must be a stable identifier of at most 128 characters")
        for field_name in ("allowed_tools", "denied_tools", "approval_required_tools"):
            values = getattr(self, field_name)
            if not isinstance(values, (set, frozenset, tuple, list)):
                raise PolicyConfigurationError(f"{field_name} must be a collection of tool names")
            try:
                normalized = frozenset(values)
            except TypeError as error:
                raise PolicyConfigurationError(f"{field_name} must contain only hashable tool names") from error
            if any(not _valid_tool_name(name) for name in normalized):
                raise PolicyConfigurationError(f"{field_name} contains an invalid tool name")
            object.__setattr__(self, field_name, normalized)

    def evaluate(self, tool_name: str) -> ToolDecision:
        if not isinstance(tool_name, str) or not tool_name or len(tool_name) > 256:
            raise PolicyEvaluationError("tool name is missing or malformed")
        if tool_name in self.denied_tools:
            outcome, reason = "deny", "explicit_deny"
        elif tool_name in self.approval_required_tools:
            outcome, reason = "approval_required", "approval_required_by_policy"
        elif tool_name in self.allowed_tools:
            outcome, reason = "allow", "explicit_allow"
        elif self.default_deny:
            outcome, reason = "deny", "default_deny"
        else:
            outcome, reason = "allow", "default_allow"
        return ToolDecision(tool_name, outcome, reason, self.policy_id, self.version)


@dataclass(frozen=True)
class ApprovalRequest:
    """In-memory request passed to an application's trusted approval interface."""

    tool_name: str
    arguments: Any = field(repr=False)
    policy_id: str
    request_digest: str
    policy_version: str | None = None


@dataclass(frozen=True)
class Approval:
    """Opaque, in-memory, one-use approval capability; never written to traces."""

    _token: str = field(repr=False)


class ApprovalAuthority:
    """Issues short-lived approvals after a trusted human or application decision."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._grants: dict[str, tuple[str, str, str | None, str, float, bool]] = {}

    def issue(self, request: ApprovalRequest, *, expires_in: float = 300.0) -> Approval:
        if not isinstance(request, ApprovalRequest):
            raise TypeError("request must be an ApprovalRequest")
        if not isinstance(expires_in, (int, float)) or not math.isfinite(expires_in) or not 0 < expires_in <= 3600:
            raise ValueError("expires_in must be greater than 0 and at most 3600 seconds")
        token = secrets.token_urlsafe(32)
        with self._lock:
            self._grants[token] = (
                request.tool_name, request.policy_id, request.policy_version, request.request_digest,
                time.monotonic() + expires_in, False,
            )
        return Approval(token)

    def consume(self, approval: Approval, request: ApprovalRequest) -> None:
        if not isinstance(approval, Approval):
            raise InvalidApprovalError("a valid approval is required")
        with self._lock:
            grant = self._grants.get(approval._token)
            if grant is None:
                raise InvalidApprovalError("approval is unknown or already used")
            tool_name, policy_id, policy_version, digest, deadline, used = grant
            if used:
                raise InvalidApprovalError("approval has already been used")
            if time.monotonic() >= deadline:
                del self._grants[approval._token]
                raise InvalidApprovalError("approval has expired")
            if (tool_name, policy_id, policy_version, digest) != (
                request.tool_name, request.policy_id, request.policy_version, request.request_digest
            ):
                raise InvalidApprovalError("approval does not match this tool call")
            self._grants[approval._token] = (*grant[:5], True)


_active_run: contextvars.ContextVar[Run | None] = contextvars.ContextVar(
    "runflect_policy_active_run", default=None
)
_active_approval: contextvars.ContextVar[Approval | None] = contextvars.ContextVar(
    "runflect_policy_active_approval", default=None
)


@contextmanager
def policy_audit_context(execution: Run) -> Iterator[None]:
    """Associate policy events emitted during an invocation with its Run record."""
    token = _active_run.set(execution)
    try:
        yield
    finally:
        _active_run.reset(token)


def _normalize_json(value: Any) -> Any:
    if value is None or isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("non-finite numeric argument")
        return value
    if isinstance(value, Mapping):
        if any(not isinstance(key, str) for key in value):
            raise ValueError("argument mapping keys must be strings")
        return {key: _normalize_json(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_normalize_json(item) for item in value]
    raise ValueError(f"unsupported tool argument value: {type(value).__name__}")


def _request(
    tool_name: str, policy_id: str, args: tuple[Any, ...], kwargs: Mapping[str, Any],
    policy_version: str | None = None,
) -> ApprovalRequest:
    normalized = _normalize_json({"args": args, "kwargs": kwargs})
    encoded = json.dumps(normalized, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(encoded.encode("utf-8")).hexdigest()
    return ApprovalRequest(tool_name, normalized, policy_id, digest, policy_version)


class ToolGuard:
    """Evaluate and enforce policy before calling a synchronous or asynchronous tool."""

    def __init__(
        self,
        policy: ToolPolicy | None = None,
        *,
        compatibility_mode: bool = False,
        db_path: str | Path | None = None,
    ) -> None:
        if policy is None and not compatibility_mode:
            raise PolicyConfigurationError(
                "provide a ToolPolicy or explicitly set compatibility_mode=True"
            )
        if policy is not None and compatibility_mode:
            raise PolicyConfigurationError("compatibility_mode cannot be combined with a ToolPolicy")
        if not isinstance(compatibility_mode, bool):
            raise PolicyConfigurationError("compatibility_mode must be a boolean")
        if policy is not None and not isinstance(policy, ToolPolicy):
            raise PolicyConfigurationError("policy must be a validated ToolPolicy")
        self.policy = policy
        self.compatibility_mode = compatibility_mode
        self.db_path = Path(db_path).expanduser() if db_path else default_db_path()
        self.approvals = ApprovalAuthority()

    @classmethod
    def compatibility(cls, *, db_path: str | Path | None = None) -> "ToolGuard":
        """Explicit legacy mode: permit any tool, recording policy_not_configured."""
        return cls(compatibility_mode=True, db_path=db_path)

    @contextmanager
    def approval_context(self, approval: Approval) -> Iterator[None]:
        """Make one approval available to wrapped calls in the current task/thread context."""
        if not isinstance(approval, Approval):
            raise InvalidApprovalError("approval_context requires an Approval")
        token = _active_approval.set(approval)
        try:
            yield
        finally:
            _active_approval.reset(token)

    def wrap(self, tool_name: str, function: Callable[..., Any]) -> Callable[..., Any]:
        """Return a signature-preserving function that enforces policy at call time.

        A keyword named ``config`` is treated as framework execution context and excluded
        from approval binding; it is still passed unchanged to the wrapped function.
        """
        if not _valid_tool_name(tool_name):
            raise PolicyConfigurationError("tool_name must be a stable identifier (letters, numbers, _, ., :, -)")
        if not callable(function):
            raise TypeError("function must be callable")
        if inspect.iscoroutinefunction(function):
            @functools.wraps(function)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                approval_args = {key: value for key, value in kwargs.items() if key != "config"}
                return await self._aexecute_call(
                    tool_name, function, args, kwargs, approval_args, _active_approval.get()
                )
            return async_wrapper

        @functools.wraps(function)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            approval_args = {key: value for key, value in kwargs.items() if key != "config"}
            return self._execute_call(
                tool_name, function, args, kwargs, approval_args, _active_approval.get()
            )
        return sync_wrapper

    def execute(
        self,
        tool_name: str,
        function: Callable[..., Any],
        *args: Any,
        approval: Approval | None = None,
        approval_kwargs: Mapping[str, Any] | None = None,
        **kwargs: Any,
    ) -> Any:
        """Run a sync tool after a durable allow decision; approval is an explicit capability."""
        if inspect.iscoroutinefunction(function):
            raise TypeError("use aexecute() for async functions")
        return self._execute_call(
            tool_name, function, args, kwargs,
            approval_kwargs if approval_kwargs is not None else kwargs,
            approval if approval is not None else _active_approval.get(),
        )

    def _execute_call(
        self,
        tool_name: str,
        function: Callable[..., Any],
        args: tuple[Any, ...],
        kwargs: Mapping[str, Any],
        approval_kwargs: Mapping[str, Any],
        approval: Approval | None,
    ) -> Any:
        policy = self.policy
        request = self._make_request(tool_name, args, approval_kwargs, policy=policy)
        decision = self._evaluate(tool_name, policy=policy)
        approved = self._authorize(decision, request, approval)
        event_id = self._record_before(decision, request, approved)
        self._consume_approval(event_id, request, approval, approved)
        try:
            result = function(*args, **dict(kwargs))
            if inspect.isawaitable(result):
                close = getattr(result, "close", None)
                if callable(close):
                    close()
                raise TypeError("sync tool returned an awaitable; declare it async and use async execution")
        except BaseException as error:
            self._record_after(event_id, executed=True, outcome="failed", error=error)
            raise
        self._record_after(event_id, executed=True, outcome="succeeded")
        return result

    async def aexecute(
        self,
        tool_name: str,
        function: Callable[..., Any],
        *args: Any,
        approval: Approval | None = None,
        approval_kwargs: Mapping[str, Any] | None = None,
        **kwargs: Any,
    ) -> Any:
        """Run an async tool after a durable allow decision."""
        if not inspect.iscoroutinefunction(function):
            raise TypeError("aexecute() requires an async function")
        return await self._aexecute_call(
            tool_name, function, args, kwargs,
            approval_kwargs if approval_kwargs is not None else kwargs,
            approval if approval is not None else _active_approval.get(),
        )

    async def _aexecute_call(
        self,
        tool_name: str,
        function: Callable[..., Any],
        args: tuple[Any, ...],
        kwargs: Mapping[str, Any],
        approval_kwargs: Mapping[str, Any],
        approval: Approval | None,
    ) -> Any:
        policy = self.policy
        request = self._make_request(tool_name, args, approval_kwargs, policy=policy)
        decision = self._evaluate(tool_name, policy=policy)
        approved = self._authorize(decision, request, approval)
        event_id = await self._record_before_async(decision, request, approved)
        self._consume_approval(event_id, request, approval, approved)
        try:
            result = await function(*args, **dict(kwargs))
        except asyncio.CancelledError as error:
            await asyncio.to_thread(self._record_after, event_id, executed=True, outcome="cancelled", error=error)
            raise
        except BaseException as error:
            await asyncio.to_thread(self._record_after, event_id, executed=True, outcome="failed", error=error)
            raise
        await asyncio.to_thread(self._record_after, event_id, executed=True, outcome="succeeded")
        return result

    async def _record_before_async(
        self, decision: ToolDecision, request: ApprovalRequest, approval_supplied: bool
    ) -> str:
        write_task = asyncio.create_task(
            asyncio.to_thread(self._record_before, decision, request, approval_supplied)
        )
        try:
            return await asyncio.shield(write_task)
        except asyncio.CancelledError as cancellation:
            event_id = await write_task
            await asyncio.to_thread(
                self._record_after,
                event_id,
                executed=False,
                outcome="cancelled",
                error=cancellation,
            )
            raise

    def _make_request(
        self, tool_name: str, args: tuple[Any, ...], kwargs: Mapping[str, Any],
        *, policy: ToolPolicy | None,
    ) -> ApprovalRequest:
        policy_id = policy.policy_id if policy else "compatibility"
        try:
            if not _valid_tool_name(tool_name):
                raise ValueError("invalid tool identifier")
            return _request(tool_name, policy_id, args, kwargs, policy.version if policy else None)
        except Exception as error:
            safe_name = tool_name if _valid_tool_name(tool_name) else "invalid_tool"
            decision = ToolDecision(safe_name, "deny", "argument_encoding_error", policy_id)
            event_id = self._record_before(decision, None, False, outcome="policy_error")
            del event_id
            raise PolicyEvaluationError("tool arguments cannot be safely fingerprinted") from error

    def _evaluate(self, tool_name: str, *, policy: ToolPolicy | None = None) -> ToolDecision:
        if self.compatibility_mode:
            return ToolDecision(tool_name, "allow", "policy_not_configured", None)
        policy = policy or self.policy
        assert policy is not None
        try:
            decision = policy.evaluate(tool_name)
            if (
                not isinstance(decision, ToolDecision)
                or decision.tool_name != tool_name
                or decision.outcome not in {"allow", "deny", "approval_required"}
                or not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", decision.reason_code)
                or decision.policy_id != policy.policy_id
                or decision.policy_version != policy.version
            ):
                raise TypeError("policy returned a malformed decision")
            return decision
        except Exception as error:
            decision = ToolDecision(tool_name, "deny", "policy_evaluation_error", policy.policy_id, policy.version)
            try:
                self._record_before(decision, None, False, outcome="policy_error", error=error)
            except AuditWriteError:
                raise
            raise PolicyEvaluationError("policy evaluation failed closed") from error

    def _authorize(
        self, decision: ToolDecision, request: ApprovalRequest, approval: Approval | None
    ) -> bool:
        if decision.outcome == "deny":
            self._record_before(decision, request, False, outcome="blocked")
            raise ToolDenied(decision)
        if decision.outcome == "approval_required":
            if approval is None:
                self._record_before(decision, request, False, outcome="awaiting_approval")
                raise ApprovalRequiredError(request)
            return True
        if decision.outcome != "allow":
            self._record_before(
                ToolDecision(decision.tool_name, "deny", "invalid_policy_outcome", decision.policy_id, decision.policy_version),
                request, False, outcome="policy_error",
            )
            raise PolicyEvaluationError("policy returned an unsupported outcome")
        return False

    def _consume_approval(
        self, event_id: str, request: ApprovalRequest, approval: Approval | None, required: bool
    ) -> None:
        if not required:
            return
        try:
            assert approval is not None
            self.approvals.consume(approval, request)
        except InvalidApprovalError as error:
            self._record_after(event_id, executed=False, outcome="blocked", error=error)
            raise

    def _record_before(
        self,
        decision: ToolDecision,
        request: ApprovalRequest | None,
        approval_supplied: bool,
        *,
        outcome: str = "pending",
        error: BaseException | None = None,
    ) -> str:
        event_id = str(uuid.uuid4())
        execution = _active_run.get()
        try:
            with storage.connection(self.db_path) as connection:
                cursor = connection.execute(
                    """INSERT INTO policy_events(event_id,run_id,tool_name,decision,reason_code,
                       policy_id,policy_version,request_digest,approval_requested,approval_supplied,
                       executed,outcome,error_type,created_at,completed_at)
                       VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        event_id, execution.run_id if execution else None, decision.tool_name,
                        decision.outcome, decision.reason_code, decision.policy_id,
                        decision.policy_version, request.request_digest if request else None,
                        int(decision.outcome == "approval_required"), int(approval_supplied),
                        0 if outcome in {"blocked", "awaiting_approval", "policy_error"} else None,
                        outcome, type(error).__name__ if error else None,
                        datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                        datetime.now(timezone.utc).isoformat(timespec="milliseconds") if outcome != "pending" else None,
                    ),
                )
                persisted = connection.execute(
                    """SELECT decision,tool_name,policy_id,policy_version,request_digest,
                              approval_requested,approval_supplied,executed,outcome
                       FROM policy_events WHERE event_id=?""", (event_id,)
                ).fetchone()
                expected = (
                    decision.outcome, decision.tool_name, decision.policy_id, decision.policy_version,
                    request.request_digest if request else None,
                    int(decision.outcome == "approval_required"), int(approval_supplied),
                    0 if outcome in {"blocked", "awaiting_approval", "policy_error"} else None,
                    outcome,
                )
                if cursor.rowcount != 1 or persisted is None or tuple(persisted) != expected:
                    raise sqlite3.IntegrityError("policy decision row was not retained")
        except BaseException as error:
            raise AuditWriteError("policy decision could not be durably recorded; tool was not executed") from error
        return event_id

    def _record_after(
        self,
        event_id: str,
        *,
        executed: bool,
        outcome: str,
        error: BaseException | None = None,
    ) -> None:
        try:
            with storage.connection(self.db_path) as connection:
                cursor = connection.execute(
                    "UPDATE policy_events SET executed=?,outcome=?,error_type=?,completed_at=? WHERE event_id=?",
                    (
                        int(executed), outcome, type(error).__name__ if error else None,
                        datetime.now(timezone.utc).isoformat(timespec="milliseconds"), event_id,
                    ),
                )
                persisted = connection.execute(
                    "SELECT executed,outcome,error_type FROM policy_events WHERE event_id=?",
                    (event_id,),
                ).fetchone()
                expected = (int(executed), outcome, type(error).__name__ if error else None)
                if cursor.rowcount != 1 or persisted is None or tuple(persisted) != expected:
                    raise sqlite3.IntegrityError("policy decision row is missing during finalization")
        except BaseException as audit_error:
            if error is not None:
                try:
                    error.add_note("Runflect could not persist the final policy outcome")
                except AttributeError:
                    pass
                return
            raise AuditWriteError("tool ran, but its final policy outcome could not be recorded") from audit_error
