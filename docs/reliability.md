# Local reliability observations

The optional read-only API exposes `GET /api/reliability?days=N` for a bounded
rolling UTC window (`1` to `90` days). The Overview selector uses 7, 30, and 90
days. The endpoint groups runs and spans by their stored start timestamp and
returns counts for `ok`, `error`, `cancelled`, and `running` runs. Success,
failure, and cancellation rates use completed runs (`ok + error + cancelled`)
as their denominator; running executions are excluded. A rate is `null` when
there are no completed runs.

Span duration summaries use finite, non-negative stored `duration_ms` values.
When that field is missing or invalid, the endpoint uses the difference between
valid timezone-aware start and end timestamps. It returns the available sample
count, unavailable count, median, and nearest-rank p95. The p95 is a descriptive
sample statistic, not a significance test or service-level guarantee. No token,
provider, or model values are inferred.

## Optional model cost attribution

The same response includes a cost observation only when an operator explicitly
sets `RUNFLECT_PRICING_CONFIG` to a local JSON pricing file (or passes
`pricing_config_path` to `create_app`). There is no bundled/default price list.
The file uses schema `runflect-pricing/v1`, a stable `config_id`, `version`,
three-letter uppercase currency, and 1–128 rows containing exact `provider`,
`model`, `input_per_million_tokens`, and `output_per_million_tokens` fields.
Rates must be decimal strings. The file is bounded to 64 KiB; duplicate fields
and duplicate provider/model rows are rejected. The response includes the
canonical configuration SHA-256 so the selected inputs are identifiable.

Only `operation.type=model` spans with explicit integer input and output token
counts and an exact provider/model rate are priced. The arithmetic uses decimal
values and does not infer missing usage, providers, models, rates, cached-token
semantics, or other billing adjustments. `priced` means every observed model
span had complete usage and a matching rate; `partial` reports only the sum of
matched, complete spans and counts missing/unmatched spans; `unpriced` means
usage exists but no spans could be priced; `no_usage` does not imply zero cost.
Without a valid config, the amount is null. The model-cost counts use the same
rolling window and 10,000-span cap as duration observations, and expose the
truncation flag. These values are local estimates under operator-supplied rates,
not provider invoices or billing guarantees.

The response is capped at the latest 10,000 matching runs and spans, and marks
the corresponding result as truncated when more rows match. The `spans.started_at`
index supports the bounded rolling query. Runflect does not add or migrate trace
columns for this endpoint. Malformed timestamps and durations do not contribute
to rates or duration samples. The API returns no run names, inputs, outputs,
error messages, tool arguments, policy contents, or approval values.

The Overview distinguishes an absent database/report, API failure, and an
available report with zero findings or runs. These local observations cover
only the selected SQLite database and configured report files; they do not
represent fleet-wide reliability.
