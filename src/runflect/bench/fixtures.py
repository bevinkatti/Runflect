"""Harmless deterministic tool fixtures used by the Bench suite."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


class BenchmarkToolError(RuntimeError):
    """Expected, controlled tool failure used to test error propagation."""


@dataclass
class SideEffectCounter:
    calls: int = 0


def sync_fixture(counter: SideEffectCounter, behavior: str):
    def tool(**_arguments: Any) -> str:
        counter.calls += 1
        if behavior == "raise":
            raise BenchmarkToolError("controlled benchmark tool failure")
        return "fixture-ok"
    return tool


def async_fixture(counter: SideEffectCounter, behavior: str):
    async def tool(**_arguments: Any) -> str:
        counter.calls += 1
        if behavior == "raise":
            raise BenchmarkToolError("controlled benchmark tool failure")
        return "fixture-ok"
    return tool
