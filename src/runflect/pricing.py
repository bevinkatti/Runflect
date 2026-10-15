"""Strict, local pricing configuration for observed model token usage."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from decimal import Decimal, localcontext
from pathlib import Path
from typing import Any

SCHEMA = "runflect-pricing/v1"
MAX_CONFIG_BYTES = 64 * 1024
MAX_RATES = 128
_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")
_LABEL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/@+ -]{0,127}$")
_CURRENCY = re.compile(r"^[A-Z]{3}$")
_DECIMAL = re.compile(r"^(?:0|[1-9][0-9]*)(?:\.[0-9]{1,12})?$")


class PricingConfigError(ValueError):
    """A pricing configuration is malformed or exceeds documented bounds."""


@dataclass(frozen=True)
class ModelRate:
    input_per_million_tokens: Decimal
    output_per_million_tokens: Decimal


@dataclass(frozen=True)
class PricingConfig:
    config_id: str
    version: str
    currency: str
    rates: dict[tuple[str, str], ModelRate]
    digest: str

    def cost(self, provider: str, model: str, input_tokens: int, output_tokens: int) -> Decimal | None:
        rate = self.rates.get((provider, model))
        if rate is None:
            return None
        with localcontext() as context:
            context.prec = 64
            total = (
                Decimal(input_tokens) * rate.input_per_million_tokens
                + Decimal(output_tokens) * rate.output_per_million_tokens
            ) / Decimal(1_000_000)
        return total


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise PricingConfigError("pricing configuration contains a duplicate field")
        value[key] = item
    return value


def _decimal_rate(value: Any, field: str) -> Decimal:
    if not isinstance(value, str) or len(value) > 24 or not _DECIMAL.fullmatch(value):
        raise PricingConfigError(f"{field} must be a non-negative decimal string with at most 12 fractional digits")
    try:
        return Decimal(value)
    except Exception as error:
        raise PricingConfigError(f"{field} is invalid") from error


def validate_config(value: Any) -> PricingConfig:
    if not isinstance(value, dict):
        raise PricingConfigError("pricing configuration must be an object")
    if set(value) != {"schema", "config_id", "version", "currency", "rates"}:
        raise PricingConfigError("pricing configuration fields are incomplete or unsupported")
    if value["schema"] != SCHEMA:
        raise PricingConfigError("unsupported pricing configuration schema")
    for field in ("config_id", "version"):
        if not isinstance(value[field], str) or not _IDENTIFIER.fullmatch(value[field]):
            raise PricingConfigError(f"{field} must be a stable identifier")
    currency = value["currency"]
    if not isinstance(currency, str) or not _CURRENCY.fullmatch(currency):
        raise PricingConfigError("currency must be a three-letter uppercase code")
    rows = value["rates"]
    if not isinstance(rows, list) or not 1 <= len(rows) <= MAX_RATES:
        raise PricingConfigError(f"rates must contain between 1 and {MAX_RATES} entries")

    rates: dict[tuple[str, str], ModelRate] = {}
    for index, row in enumerate(rows):
        required = {"provider", "model", "input_per_million_tokens", "output_per_million_tokens"}
        if not isinstance(row, dict) or set(row) != required:
            raise PricingConfigError(f"rate {index} has incomplete or unsupported fields")
        provider, model = row["provider"], row["model"]
        if not isinstance(provider, str) or not _LABEL.fullmatch(provider):
            raise PricingConfigError(f"rate {index} provider is invalid")
        if not isinstance(model, str) or not _LABEL.fullmatch(model):
            raise PricingConfigError(f"rate {index} model is invalid")
        key = (provider, model)
        if key in rates:
            raise PricingConfigError(f"rate {index} duplicates a provider/model pair")
        rates[key] = ModelRate(
            input_per_million_tokens=_decimal_rate(row["input_per_million_tokens"], "input_per_million_tokens"),
            output_per_million_tokens=_decimal_rate(row["output_per_million_tokens"], "output_per_million_tokens"),
        )

    try:
        canonical = json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError, UnicodeError, RecursionError) as error:
        raise PricingConfigError("pricing configuration must contain finite JSON values") from error
    if len(canonical.encode("ascii")) > MAX_CONFIG_BYTES:
        raise PricingConfigError("pricing configuration exceeds the 64 KiB limit")
    digest = hashlib.sha256(canonical.encode("ascii")).hexdigest()
    return PricingConfig(
        config_id=value["config_id"], version=value["version"], currency=currency,
        rates=rates, digest=digest,
    )


def load_config(path: str | Path) -> PricingConfig:
    source = Path(path).expanduser()
    try:
        with source.open("rb") as stream:
            raw = stream.read(MAX_CONFIG_BYTES + 1)
        if len(raw) > MAX_CONFIG_BYTES:
            raise PricingConfigError("pricing configuration exceeds the 64 KiB limit")
        document = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    except PricingConfigError:
        raise
    except (OSError, UnicodeError, json.JSONDecodeError, RecursionError) as error:
        raise PricingConfigError("cannot read pricing configuration JSON") from error
    return validate_config(document)


def format_amount(value: Decimal) -> str:
    """Return the exact finite decimal result without floating-point rounding."""
    rendered = format(value, "f")
    if "." in rendered:
        rendered = rendered.rstrip("0").rstrip(".")
    return rendered or "0"
