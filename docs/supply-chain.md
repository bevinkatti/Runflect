# Local repository inventory and static checks

Runflect's optional local repository scanner produces `runflect-supply-chain-report/v1`. It is one explicit repository scan, not a hosted service. It does not execute repository files, install dependencies, access the network, query an advisory database, or scan the machine outside the path passed on the command line.

## Run a scan

From the repository root:

```powershell
New-Item -ItemType Directory -Force .runflect | Out-Null
runflect supply-chain scan . --output .runflect/supply-chain-report.json
```

The command prints a compact summary and each finding. Add `--json` to write the complete report to stdout, or `--fail-on low|medium|high|critical` to return exit code 1 if a finding at or above that severity exists. The default `--fail-on none` is inventory-only and exits 0 after a completed scan even when findings are present. Invalid repository paths return 2; report read/write failures return 3. Findings are not automatically treated as vulnerabilities or build failures.

To make the report available in the local web application, set this before starting `runflect-web-api`:

```powershell
$env:RUNFLECT_SUPPLY_CHAIN_REPORT = (Join-Path (Get-Location) ".runflect\supply-chain-report.json")
```

If the variable is unset, a source checkout uses `.runflect/supply-chain-report.json` when it exists. The API accepts only the report schema, sanitizes every returned field, applies a 5 MiB file bound, and exposes findings as read-only local data. Restart the API to pick up a new report path.

## What is scanned

The scanner recognizes Python `pyproject.toml`, `requirements.txt` and `requirements-*.txt`, `uv.lock`, `poetry.lock`, and `Pipfile.lock`; JavaScript `package.json` and npm package-lock v2/v3; Dockerfile and Containerfile `FROM` / explicit root-user instructions; `.github/workflows/*.yml` and `*.yaml` line patterns; `.mcp.json` / `mcp.json`; and literal model identifiers used by Python `from_pretrained(...)` calls or `model=` / `model_name=` call keywords.

The graph contains repository file, project, dependency, lock-resolved dependency, container image, CI action, model reference, and configured MCP server nodes. Edges carry a source path and line where available. `pkg:pypi/...` and `pkg:npm/...` identifiers distinguish declared packages from concrete lockfile versions. A lockfile edge establishes what that file records; it does not establish that the installed environment matches it.

Common generated directories and virtual environments are skipped, symlinks are not followed, recognized files are bounded to 5 MiB each, and scanning stops after 20,000 recognized candidates or 100,000 directory entries. Common `.gitignore` globs are applied. Nested negation beneath a parent directory that was already excluded is not reconstructed. Unsupported lockfile formats, malformed files, unreadable files, and skipped paths appear in report coverage instead of being silently presented as analyzed.

On Python 3.10, install `python -m pip install -e ".[supply-chain]"` to parse TOML manifests and lockfiles; the extra installs `tomli` only on Python versions below 3.11. Python 3.11 and newer use the standard-library TOML parser. Other core Runflect features remain dependency-free.

## Findings and limits

Current rules report non-exact dependency declarations, container base images without digest references, explicit `USER root` / `USER 0`, workflow actions not pinned to a full commit SHA, explicit `permissions: write-all`, and a limited `pull_request_target` plus contributor-checkout pattern. Findings include a stable rule ID, severity, source location, bounded evidence, confidence, explanation, limitation, and suggested review. These checks identify configuration patterns only. They do not label packages vulnerable based on age, popularity, or version range. No CVE or other advisory matching is implemented.

MCP inventory records configured server names, the basename of a stdio command or the HTTP(S) hostname. It omits command arguments, environment values, URL paths, and query strings. Model references are marked `provenance: unverified`; they do not verify model ownership, downloads, integrity, or runtime use. Arbitrary source text and prompt files are not collected.

`scan_fingerprint` hashes normalized graph, findings, parse diagnostics, and unsupported/skipped records, excluding the scan timestamp. Re-scanning unchanged supported inputs should keep the same fingerprint. The report is not signed, and it is not a full SBOM. Dependency resolution, runtime reachability, vulnerability coverage, malware, model provenance, and exploitable behavior are not measured.

The scan report remains `runflect-supply-chain-report/v1`; its `runtime_relationships.status` remains `unknown` because the scanner has no runtime database context and never infers joins. An optional runtime join is performed by the local API from explicitly recorded span metadata, as described below. Tool/package names, policy events, and Bench scenarios are not matching evidence.

## Stable component IDs and runtime attribution

Use the graph node `id` emitted by the scanner as the stable component identity. IDs are scoped to one repository report, not globally unique: `file:` IDs use the exact repository-relative POSIX path (case and Unicode are preserved); `pkg:pypi/` IDs normalize Python names by lowercasing and replacing each run of `-`, `_`, or `.` with `-`; `pkg:npm/` IDs lowercase the package name; declared packages end in `@declared` and resolved lock entries use `@<version>`. `project:npm:` IDs include the manifest directory. Model, container-image, and MCP IDs use a 20-hex-character SHA-256 prefix over their canonical input. CI action IDs include the action coordinate and reference. Use the ID from the actual report instead of recreating these rules in application code.

The scanner deliberately merges package spellings that normalize to the same ecosystem/name/scope into one graph identity and combines their source evidence. Declared and versioned package identities remain distinct. Repeated IDs with the same kind and canonical display name merge source evidence; a collision with a different kind or name aborts the scan with a generic error and writes no report. If an API report contains duplicate occurrences of one component ID, it treats that ID as ambiguous and excludes it from matching. A future incompatible identity change requires a new report schema version; this milestone adds no scanner node format or SQLite schema migration.

Instrumentation may opt in per span with `execution.span("load catalog", component_id="file:src/catalog.py")`. The ID must be a bounded, safe scanner-style identifier. No identity is created from span names, tool names, model names, or package strings. The recorder stores it as the allowlisted scalar `component.id` in the existing `attributes_json`; omitted values leave old behavior and traces unchanged. Adapters do not guess a component ID.

Only an individual span carrying a `component.id` that exactly matches one unique node ID in the configured report is linked. The API response's `runtime_correlations` includes the run/span IDs, safe span name/status, the exact attribute evidence, matching method `explicit_component_id`, and confidence `explicit` (the attribution was asserted by the instrumentation caller). This does not prove that the component caused the event, that a package was installed, or that a dependency was reached. Tool-name-only matches, run names, policy audit rows, grants, and scenario labels are never joined. Old traces without the attribute, malformed metadata, IDs absent from the report, duplicate report identities, or an unavailable database remain unknown/unmatched. Multiple spans may explicitly reference one component; that is a list of separate assertions, not an ambiguity. Correlation is limited to the newest 10,000 spans with attributes; the API flags when that bound is reached.

The Supply Chain UI shows links on components and findings only when the API returns this explicit evidence. Otherwise it says the relationship is unknown. Links navigate to the recorded run and attributed span. Inputs, outputs, policy configuration, approval material, and arbitrary attributes are not returned as correlation evidence.

The scanner does not change the SQLite schema, policy state, run records, or agent execution. The API is read-only and local; correlation performs no mutation or tool execution. This is not a security assessment or substitute for a full software supply-chain review.
