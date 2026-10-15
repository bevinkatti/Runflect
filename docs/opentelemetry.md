# Exporting recorded traces to OpenTelemetry

Runflect can export a completed SQLite trace explicitly to any OpenTelemetry SDK SpanExporter. Core recording does not import or require OpenTelemetry.

Install Runflect's optional API and SDK dependencies:

```sh
python -m pip install -e ".[opentelemetry]"
```

Then pass a trace ID and the exporter you want to use:

```python
from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
from runflect.integrations.opentelemetry import export_trace

exporter = OTLPSpanExporter()  # Uses that exporter's standard environment configuration.
result = export_trace(
    "<run-id-from-runflect>",
    exporter,
    db_path=".runflect/traces.sqlite3",
)
print(result.span_count, result.already_exported)
```

The OTLP exporter is a separate OpenTelemetry package. For the gRPC example above, install `opentelemetry-exporter-otlp-proto-grpc`; install the matching package for another transport. Configure its endpoint, TLS, and credentials using that exporter's documentation, then pass its exporter instance to `export_trace`. A collector is optional; any compatible collector or vendor exporter can be used. Runflect itself does not configure credentials, contact a backend automatically, or install an exporter package.

## Mapping

- The Runflect run_id UUID becomes the 128-bit OpenTelemetry trace ID.
- Each Runflect span UUID is deterministically mapped to a nonzero 64-bit OpenTelemetry span ID. Parent IDs use the same mapping, preserving source parent-child relationships.
- Runflect spans are emitted as OpenTelemetry INTERNAL spans. There is no extra span for the Runflect Run.
- Stored start and end timestamps become OpenTelemetry nanosecond timestamps. The original monotonic duration_ms is retained as runflect.duration_ms; OpenTelemetry's duration is derived from its start and end timestamps.
- Status ok maps to OpenTelemetry OK; error maps to ERROR, with a safe exception class name as its description when present. OpenTelemetry has no cancelled status, so cancelled remains UNSET and is identified by runflect.status=cancelled (and error.type when available).
- The export includes the allowlisted scalar span attributes already stored by Runflect, plus runflect.status and runflect.duration_ms. Resource metadata includes only service.name=runflect.

## Privacy

Export does not load or send span input/output JSON, error messages, policy events, policy files, approval requests, or approval grants. The attribute map is filtered again through Runflect's existing key/type/length allowlist and a credential-like value filter. Malformed optional attribute JSON is omitted and counted in TraceExportResult.dropped_metadata_count. Unknown or unsafe metadata is omitted.

Span names are required for useful trace display and are exported when they are bounded and do not match known credential patterns; a suspicious name becomes runflect.span. Keep names as static operation labels. Neither this filter nor key-based redaction detects all secrets or personal data embedded in arbitrary strings. Review your chosen exporter and destination because exported telemetry leaves the local SQLite boundary.

## Failure and repeat behavior

Only completed runs with completed spans and valid IDs/timestamps are exported. Missing or malformed optional attributes are omitted. An absent parent row is exported as a root span and counted in orphaned_parent_count; parent cycles, malformed core IDs/timestamps, incomplete traces, and empty traces raise TraceExportError.

The exporter receives one batch. Exceptions and unsuccessful results raise a generic TraceExportError so arbitrary exporter diagnostics cannot leak values into application error output. A successful export is deduplicated by exporter object, database path, and run ID within the current process; repeating the call returns already_exported=True. No export marker is written to the Runflect database. A process restart or a different exporter instance can send the same deterministic IDs again, so configure your telemetry backend to handle duplicate IDs as appropriate.

If an exporter reports failure after accepting part of a batch, Runflect does not mark the trace exported. An explicit retry may resend spans the backend already accepted. Export is synchronous, one batch per trace, and has no built-in retry, batching queue, or background worker. Export failure does not rerun or change the recorded tool or agent execution.
