"""Reliability percentiles and optional model-cost observations for the local API."""

from __future__ import annotations

import json
import math
import sqlite3
from decimal import Decimal, localcontext
from pathlib import Path

from ..pricing import PricingConfig, PricingConfigError, format_amount, load_config
from .models import ReliabilityCost
from .sanitizers import _TOKEN_ATTRIBUTES, _safe_attributes


def _reliability_percentile(samples: list[float], percentile: float) -> float | None:
    if not samples:
        return None
    ordered = sorted(samples)
    rank = max(1, math.ceil(percentile * len(ordered)))
    return round(ordered[rank - 1], 3)


def _model_cost_observations(
    rows: list[sqlite3.Row], pricing_path: Path | None, *, truncated: bool,
    database_missing: bool = False,
) -> ReliabilityCost:
    config: PricingConfig | None = None
    if pricing_path is None:
        pricing_state, config_error = "not_configured", "pricing_not_configured"
    else:
        try:
            config = load_config(pricing_path)
            pricing_state, config_error = "ready", None
        except PricingConfigError:
            pricing_state, config_error = "invalid", "pricing_config_invalid"

    model_spans = usage_spans = priced_spans = unpriced_usage_spans = missing_usage_spans = 0
    total = Decimal(0)
    token_keys = _TOKEN_ATTRIBUTES
    for row in rows:
        raw = row["attributes_json"]
        if not isinstance(raw, str) or len(raw) > 64 * 1024:
            continue
        try:
            document = json.loads(raw)
        except (json.JSONDecodeError, RecursionError):
            continue
        if not isinstance(document, dict) or document.get("operation.type") != "model":
            continue
        model_spans += 1
        usage_present = any(key in document for key in token_keys)
        if not usage_present:
            missing_usage_spans += 1
            continue
        usage_spans += 1
        attributes = _safe_attributes(raw)
        input_tokens = attributes.get("gen_ai.usage.input_tokens")
        output_tokens = attributes.get("gen_ai.usage.output_tokens")
        provider = attributes.get("model.provider")
        model = attributes.get("model.name")
        if (config is None or not isinstance(provider, str) or not isinstance(model, str)
                or type(input_tokens) is not int or type(output_tokens) is not int):
            unpriced_usage_spans += 1
            continue
        cost = config.cost(provider, model, input_tokens, output_tokens)
        if cost is None:
            unpriced_usage_spans += 1
            continue
        priced_spans += 1
        with localcontext() as context:
            context.prec = 64
            total += cost

    config_fields = {
        "config_id": config.config_id if config else None,
        "config_version": config.version if config else None,
        "config_sha256": config.digest if config else None,
        "currency": config.currency if config else None,
    }
    if database_missing:
        status, reason, amount = "unavailable", "database_missing", None
    elif config is None:
        status, reason, amount = "unavailable", config_error, None
    elif model_spans == 0 or usage_spans == 0:
        status, reason, amount = "no_usage", "no_explicit_model_usage", None
    elif priced_spans == 0:
        status, reason, amount = "unpriced", "no_exact_rate_match", None
    else:
        partial = unpriced_usage_spans > 0 or missing_usage_spans > 0
        status, reason = ("partial", "some_model_spans_unpriced") if partial else ("priced", None)
        amount = format_amount(total)

    return ReliabilityCost(
        pricing_state=pricing_state, status=status, reason_code=reason,
        **config_fields, amount=amount, model_span_count=model_spans,
        usage_span_count=usage_spans, priced_span_count=priced_spans,
        unpriced_usage_span_count=unpriced_usage_spans,
        missing_usage_span_count=missing_usage_spans, truncated=truncated,
        method="Exact provider/model match; explicit input/output token counts; configured per-million-token rates",
    )
