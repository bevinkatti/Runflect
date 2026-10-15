"""Bounded, local-only repository inventory and deterministic risk checks.

The scanner reads recognized manifests and configuration formats only. It never
resolves packages, downloads advisory data, or executes repository code.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:  # Python 3.10 remains supported by the core package.
    import tomllib
except ImportError:  # pragma: no cover - exercised on Python 3.10 CI
    try:
        import tomli as tomllib  # type: ignore[no-redef,import-not-found]
    except ImportError:
        tomllib = None  # type: ignore[assignment]


REPORT_SCHEMA = "runflect-supply-chain-report/v1"
SCANNER_VERSION = "0.1.0"
MAX_FILE_BYTES = 5_242_880
MAX_FILES = 20_000
MAX_ENTRIES = 100_000
_SKIP_DIRS = {
    ".git", ".hg", ".svn", ".venv", "venv", "env", "node_modules", ".next",
    ".turbo", "dist", "build", "target", "out", "coverage", ".mypy_cache",
    ".pytest_cache", "__pycache__", ".ruff_cache", ".tox", ".runflect",
    ".aws", ".ssh", ".azure", ".gcloud", ".codex", ".agents", ".secrets",
    "secrets", "credentials",
}
_AI_PACKAGES = {
    "anthropic", "autogen", "crewai", "dspy", "google-generativeai", "langchain",
    "langchain-core", "langgraph", "llama-index", "litellm", "openai", "transformers",
    "huggingface-hub", "semantic-kernel", "sentence-transformers",
}
_SECRET = re.compile(r"(?i)(?:\bbearer\s+\S+|\b(?:api[_-]?key|password|secret|token|credential)\s*[:=]\s*\S+|\bsk-[a-z0-9_-]{12,}\b|\bgh[pousr]_[a-z0-9]{12,}\b)")
_REQ = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9_.-]*)(?:\[([^]]+)\])?\s*(.*)$")
_PY_SPEC = re.compile(r"(===|==|~=|!=|<=|>=|<|>)\s*([A-Za-z0-9.*+!_-]+)")
_NPM_NAME = re.compile(r"^(?:@[a-z0-9_.-]+/)?[a-z0-9_.-]+$", re.I)


class ScanError(RuntimeError):
    """A repository scan could not be completed safely."""


def _safe_name(value: Any, limit: int = 200) -> str | None:
    if not isinstance(value, str):
        return None
    value = value.strip()
    if not value or len(value) > limit or _SECRET.search(value):
        return None
    return value


def _norm_python(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _digest(value: Any) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    return hashlib.sha256(encoded).hexdigest()


def _line_for(path: Path, needle: str) -> int | None:
    try:
        with path.open("r", encoding="utf-8-sig") as stream:
            for number, line in enumerate(stream, 1):
                if needle in line:
                    return number
    except (OSError, UnicodeError):
        pass
    return None


def _glob_match(path: str, pattern: str) -> bool:
    """Match a small gitignore glob subset without letting `*` cross `/`."""
    output: list[str] = []
    index = 0
    while index < len(pattern):
        char = pattern[index]
        if char == "*":
            if index + 1 < len(pattern) and pattern[index + 1] == "*":
                if index + 2 < len(pattern) and pattern[index + 2] == "/":
                    output.append("(?:.*/)?")
                    index += 3
                    continue
                output.append(".*")
                index += 2
                continue
            output.append("[^/]*")
        elif char == "?":
            output.append("[^/]")
        elif char == "[":
            end = pattern.find("]", index + 1)
            if end < 0:
                output.append(r"\[")
            else:
                content = pattern[index + 1:end]
                if content.startswith("!"):
                    content = "^" + content[1:]
                output.append("[" + content + "]")
                index = end
        else:
            output.append(re.escape(char))
        index += 1
    return re.fullmatch("".join(output), path) is not None


def _specifier_pinned(specifier: str) -> bool:
    """True only for an exact Python or npm version, not a range or wildcard."""
    specifier = specifier.strip()
    if not specifier:
        return False
    if specifier.startswith(("==", "===")):
        value = re.sub(r"^={2,3}", "", specifier).strip()
        return bool(value) and "*" not in value and "," not in value
    return bool(re.fullmatch(r"v?\d+(?:\.\d+){1,3}(?:[-+][A-Za-z0-9.-]+)?", specifier))


def _display_specifier(specifier: str) -> str:
    """Keep conventional version syntax; never echo URLs or custom references."""
    specifier = specifier.strip()
    if not specifier:
        return "unspecified"
    if re.fullmatch(r"[~^<>=|*xX0-9.,+ -]{1,120}", specifier):
        return specifier
    return "nonstandard"


class _IgnoreRules:
    def __init__(self) -> None:
        self.rules: list[tuple[str, str, bool, bool, bool]] = []

    def add_file(self, root: Path, directory: Path) -> list[str]:
        problems: list[str] = []
        ignore_file = directory / ".gitignore"
        try:
            lines = ignore_file.read_text(encoding="utf-8-sig").splitlines()
        except FileNotFoundError:
            return problems
        except (OSError, UnicodeError):
            problems.append(ignore_file.relative_to(root).as_posix())
            return problems
        base = directory.relative_to(root).as_posix()
        if base == ".":
            base = ""
        for raw in lines:
            value = raw.strip()
            if not value or value.startswith("#"):
                continue
            negate = value.startswith("!")
            if negate:
                value = value[1:]
            anchored = value.startswith("/")
            value = value.lstrip("/")
            directory_only = value.endswith("/")
            value = value.rstrip("/")
            if not value or "\\" in value:
                problems.append(ignore_file.relative_to(root).as_posix())
                continue
            self.rules.append((base, value, negate, directory_only, anchored))
        return problems

    def ignored(self, relative: str, is_dir: bool = False) -> bool:
        ignored = False
        for base, pattern, negate, directory_only, anchored in self.rules:
            if base and not (relative == base or relative.startswith(base + "/")):
                continue
            sub = relative[len(base):].lstrip("/") if base else relative
            path_scoped = anchored or "/" in pattern
            if directory_only:
                candidates = ["/".join(sub.split("/")[:depth]) for depth in range(1, len(sub.split("/")) + (1 if is_dir else 0))]
                matches = any(_glob_match(candidate, pattern) if path_scoped else _glob_match(candidate.rsplit("/", 1)[-1], pattern) for candidate in candidates)
            elif path_scoped:
                matches = _glob_match(sub, pattern)
            else:
                matches = any(_glob_match(part, pattern) for part in sub.split("/"))
            if matches:
                ignored = not negate
        return ignored


class _Builder:
    def __init__(self, root: Path):
        self.root = root
        self.nodes: dict[str, dict[str, Any]] = {}
        self.edges: dict[tuple[str, str, str, str, int | None], dict[str, Any]] = {}
        self.findings: dict[str, dict[str, Any]] = {}
        self.parse_errors: list[dict[str, str]] = []
        self.unsupported: list[dict[str, str]] = []
        self.skipped: list[dict[str, str]] = []
        self.supported_sources: set[str] = set()
        self.source_files: set[str] = set()
        self.declared_packages: dict[tuple[str, str], set[str]] = {}
        self.locked_packages: dict[tuple[str, str], set[str]] = {}

    def node(self, node_id: str, kind: str, name: str, **fields: Any) -> str:
        if node_id not in self.nodes:
            self.nodes[node_id] = {"id": node_id, "kind": kind, "name": name, **fields}
        else:
            node = self.nodes[node_id]
            hashed_identity = node_id.startswith(("model:", "container-image:", "mcp-server:"))
            if node.get("kind") != kind or (hashed_identity and node.get("name") != name):
                raise ScanError("component identifier collision; no report was written")
            sources = set(node.get("sources", [])) | set(fields.get("sources", []))
            if sources:
                node["sources"] = sorted(sources)
        return node_id

    def edge(self, source: str, target: str, kind: str, path: str, line: int | None = None) -> None:
        key = source, target, kind, path, line
        self.edges[key] = {"source": source, "target": target, "type": kind, "location": {"path": path, "line": line}}

    def finding(self, *, rule: str, severity: str, title: str, explanation: str,
                component: str | None, path: str, line: int | None,
                evidence: dict[str, Any], remediation: str, confidence: str = "high",
                limitation: str = "Static repository evidence only; this is not proof of exploitability.") -> None:
        clean_evidence = {key: value for key, value in evidence.items() if isinstance(value, (str, int, bool)) and not (isinstance(value, str) and (_SECRET.search(value) or len(value) > 200))}
        identity = {"rule_id": rule, "component": component, "path": path, "line": line, "evidence": clean_evidence}
        finding_id = "finding:" + _digest(identity)[:24]
        self.findings[finding_id] = {
            "id": finding_id, "rule_id": rule, "severity": severity, "title": title,
            "explanation": explanation, "component_id": component, "location": {"path": path, "line": line},
            "evidence": clean_evidence, "confidence": confidence, "limitations": limitation,
            "remediation": remediation,
        }

    def source_node(self, relative: str) -> str:
        return self.node("file:" + relative, "repository-file", relative, path=relative)

    def package_node(self, ecosystem: str, name: str, version: str | None, path: str,
                     *, direct: bool, version_spec: str | None = None, group: str | None = None) -> str:
        norm = _norm_python(name) if ecosystem == "pypi" else name.lower()
        safe_version = version if version and re.fullmatch(r"[A-Za-z0-9.+_-]{1,100}", version) and not _SECRET.search(version) else None
        qualifier = "@" + safe_version if safe_version else "@declared"
        node_id = f"pkg:{ecosystem}/{norm}{qualifier}"
        fields: dict[str, Any] = {"ecosystem": ecosystem, "version": safe_version, "sources": [path], "direct": direct}
        if version_spec:
            fields["version_spec"] = version_spec[:120]
        if group:
            fields["group"] = group[:80]
        result = self.node(node_id, "dependency", norm, **fields)
        if norm in _AI_PACKAGES:
            self.nodes[result]["category"] = "ai-framework"
        self.source_files.add(path)
        source = self.source_node(path)
        self.edge(source, result, "declares_dependency" if direct else "locks_dependency", path)
        package_map = self.declared_packages if direct else self.locked_packages
        package_map.setdefault((ecosystem, norm), set()).add(result)
        return result


def _walk(root: Path, builder: _Builder) -> list[Path]:
    rules = _IgnoreRules()
    files: list[Path] = []
    entries_seen = 0
    for current, dirs, names in os.walk(root, topdown=True, followlinks=False):
        directory = Path(current)
        for problem in rules.add_file(root, directory):
            builder.skipped.append({"path": problem, "reason": "could_not_read_ignore_rules"})
        relative_dir = directory.relative_to(root).as_posix()
        kept: list[str] = []
        for name in sorted(dirs):
            path = directory / name
            rel = (Path(relative_dir) / name).as_posix() if relative_dir != "." else name
            if name.lower() in _SKIP_DIRS or path.is_symlink() or rules.ignored(rel, True):
                builder.skipped.append({"path": rel, "reason": "default_or_gitignore_excluded"})
            else:
                kept.append(name)
        dirs[:] = kept
        entries_seen += len(dirs) + len(names)
        if entries_seen > MAX_ENTRIES:
            builder.skipped.append({"path": relative_dir, "reason": "directory_entry_limit"})
            dirs[:] = []
            return files
        for name in sorted(names):
            path = directory / name
            rel = (Path(relative_dir) / name).as_posix() if relative_dir != "." else name
            if path.is_symlink():
                builder.skipped.append({"path": rel, "reason": "symlink_not_followed"})
                continue
            if rules.ignored(rel):
                builder.skipped.append({"path": rel, "reason": "gitignore_excluded"})
                continue
            try:
                size = path.stat().st_size
            except OSError:
                builder.skipped.append({"path": rel, "reason": "stat_failed"})
                continue
            if size > MAX_FILE_BYTES:
                builder.skipped.append({"path": rel, "reason": "file_size_limit"})
                continue
            if _recognized(path, rel):
                files.append(path)
                if len(files) >= MAX_FILES:
                    builder.skipped.append({"path": ".", "reason": "file_count_limit"})
                    return files
    return files


def _recognized(path: Path, relative: str) -> bool:
    name = path.name.lower()
    if name in {"pyproject.toml", "package.json", "package-lock.json", "uv.lock", "poetry.lock", "pipfile.lock", ".mcp.json", "mcp.json"}:
        return True
    if name == "requirements.txt" or (name.startswith("requirements-") and name.endswith(".txt")):
        return True
    if name in {"yarn.lock", "pnpm-lock.yaml", "bun.lockb", "pipfile"} or name.endswith(".in"):
        return True
    if name == "dockerfile" or name.startswith("dockerfile.") or name in {"containerfile", "containerfile.dev"}:
        return True
    if relative.startswith(".github/workflows/") and name.endswith((".yml", ".yaml")):
        return True
    return path.suffix.lower() == ".py"


def _read_text(path: Path, builder: _Builder) -> str | None:
    try:
        return path.read_text(encoding="utf-8-sig")
    except UnicodeError:
        builder.parse_errors.append({"path": path.relative_to(builder.root).as_posix(), "reason": "invalid_utf8"})
    except OSError:
        builder.parse_errors.append({"path": path.relative_to(builder.root).as_posix(), "reason": "unreadable_file"})
    return None


def _add_unpinned(builder: _Builder, package_node: str, package: str, ecosystem: str,
                  spec: str, path: str, line: int | None) -> None:
    if _specifier_pinned(spec):
        return
    builder.finding(
        rule="dependency.not_exactly_pinned", severity="low",
        title="Dependency declaration is not an exact version",
        explanation=f"The {ecosystem} declaration for {package} does not specify one exact version. A refresh or environment-specific resolver may select different versions.",
        component=package_node, path=path, line=line,
        evidence={"ecosystem": ecosystem, "declared_specifier": _display_specifier(spec)},
        remediation="Use a lockfile for reproducible resolution and review dependency updates before adopting them.",
        confidence="high",
        limitation="This rule identifies a non-exact declaration; it does not establish that the package is vulnerable or exploitable.",
    )


def _scan_pyproject(path: Path, builder: _Builder, data: bytes) -> None:
    rel = path.relative_to(builder.root).as_posix()
    if tomllib is None:
        builder.unsupported.append({"path": rel, "reason": "TOML parsing requires Python 3.11 or newer"})
        return
    try:
        document = tomllib.loads(data.decode("utf-8-sig"))
    except (UnicodeError, ValueError) as error:
        builder.parse_errors.append({"path": rel, "reason": "invalid_toml"})
        return
    project = document.get("project", {})
    declarations: list[tuple[str, str]] = []
    if isinstance(project, dict):
        for item in project.get("dependencies", []) if isinstance(project.get("dependencies", []), list) else []:
            if isinstance(item, str):
                declarations.append((item, "runtime"))
        optional = project.get("optional-dependencies", {})
        if isinstance(optional, dict):
            for group, entries in optional.items():
                if isinstance(entries, list):
                    declarations.extend((item, f"optional:{group}") for item in entries if isinstance(item, str))
    if not declarations:
        builder.supported_sources.add(rel)
    for declaration, group in declarations:
        match = _REQ.match(declaration)
        if not match:
            builder.unsupported.append({"path": rel, "reason": "unsupported_PEP_508_dependency_declaration"})
            continue
        name = match.group(1)
        spec = match.group(3).split(";")[0].strip()
        operators = _PY_SPEC.findall(spec)
        normalized_spec = ",".join(operator + version for operator, version in operators)
        line = _line_for(path, name)
        package = builder.package_node("pypi", name, None, rel, direct=True, version_spec=normalized_spec, group=group)
        _add_unpinned(builder, package, name, "PyPI", normalized_spec, rel, line)
        builder.supported_sources.add(rel)


def _scan_requirements(path: Path, builder: _Builder, text: str) -> None:
    rel = path.relative_to(builder.root).as_posix()
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("--hash="):
            continue
        if line.startswith(("-r ", "--requirement ", "-c ", "--constraint ")):
            builder.unsupported.append({"path": rel, "reason": "nested_requirement_file_not_followed"})
            continue
        if line.startswith("-") or line.startswith(("git+", "http://", "https://", "file:")):
            builder.unsupported.append({"path": rel, "reason": "requirement_option_or_direct_reference_not_resolved"})
            continue
        declaration = line.split(" #", 1)[0].strip()
        match = _REQ.match(declaration)
        if not match:
            builder.unsupported.append({"path": rel, "reason": "unrecognized_requirement_line"})
            continue
        name, remainder = match.group(1), match.group(3).split(";")[0].strip()
        spec = ",".join(operator + version for operator, version in _PY_SPEC.findall(remainder))
        package = builder.package_node("pypi", name, None, rel, direct=True, version_spec=spec, group="requirements")
        _add_unpinned(builder, package, name, "PyPI", spec, rel, number)
        builder.supported_sources.add(rel)


def _scan_pipfile_lock(path: Path, builder: _Builder, document: Any) -> None:
    rel = path.relative_to(builder.root).as_posix()
    if not isinstance(document, dict):
        builder.parse_errors.append({"path": rel, "reason": "invalid_lockfile_shape"})
        return
    for group in ("default", "develop"):
        dependencies = document.get(group, {})
        if not isinstance(dependencies, dict):
            continue
        for name, detail in dependencies.items():
            if not isinstance(name, str):
                continue
            version = detail.get("version") if isinstance(detail, dict) else None
            version = version[2:] if isinstance(version, str) and version.startswith("==") else version
            builder.package_node("pypi", name, version if isinstance(version, str) else None, rel, direct=True, group=f"pipfile:{group}")
    builder.supported_sources.add(rel)


def _scan_package_json(path: Path, builder: _Builder, document: Any) -> dict[str, str]:
    rel = path.relative_to(builder.root).as_posix()
    if not isinstance(document, dict):
        builder.parse_errors.append({"path": rel, "reason": "invalid_manifest_shape"})
        return {}
    root_name = document.get("name")
    project = builder.node("project:npm:" + path.parent.relative_to(builder.root).as_posix(), "project", root_name if isinstance(root_name, str) else "npm project", path=rel)
    declarations: dict[str, str] = {}
    for group in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        entries = document.get(group, {})
        if not isinstance(entries, dict):
            continue
        for name, spec in entries.items():
            if not isinstance(name, str) or not _NPM_NAME.fullmatch(name) or not isinstance(spec, str):
                builder.unsupported.append({"path": rel, "reason": "invalid_npm_dependency_entry"})
                continue
            package = builder.package_node("npm", name, None, rel, direct=True, version_spec=_display_specifier(spec), group=group)
            _add_unpinned(builder, package, name, "npm", spec, rel, _line_for(path, '"' + name + '"'))
            builder.edge(project, package, "declares_dependency", rel, _line_for(path, '"' + name + '"'))
            declarations[name] = package
    builder.supported_sources.add(rel)
    return declarations


def _npm_package_name(lock_path: str, entry: dict[str, Any]) -> str | None:
    name = entry.get("name")
    if isinstance(name, str) and _NPM_NAME.fullmatch(name):
        return name
    parts = lock_path.split("node_modules/")
    if len(parts) < 2:
        return None
    tail = parts[-1].split("/")
    if tail[0].startswith("@") and len(tail) > 1:
        candidate = tail[0] + "/" + tail[1]
    else:
        candidate = tail[0]
    return candidate if _NPM_NAME.fullmatch(candidate) else None


def _scan_package_lock(path: Path, builder: _Builder, document: Any) -> None:
    rel = path.relative_to(builder.root).as_posix()
    if not isinstance(document, dict) or document.get("lockfileVersion") not in {2, 3}:
        builder.unsupported.append({"path": rel, "reason": "only_npm_lockfile_versions_2_and_3_are_supported"})
        return
    packages = document.get("packages")
    if not isinstance(packages, dict):
        builder.unsupported.append({"path": rel, "reason": "npm_lockfile_packages_map_missing"})
        return
    ids: dict[str, str] = {}
    package_records: dict[str, dict[str, Any]] = {}
    for lock_path, entry in packages.items():
        if not isinstance(lock_path, str) or not lock_path or not isinstance(entry, dict):
            continue
        name = _npm_package_name(lock_path, entry)
        if not name:
            continue
        version = entry.get("version")
        version = version if isinstance(version, str) else None
        node_id = builder.package_node("npm", name, version, rel, direct=False, group="lockfile")
        ids[lock_path] = node_id
        package_records[lock_path] = entry
    for lock_path, entry in package_records.items():
        dependencies = entry.get("dependencies", {})
        if not isinstance(dependencies, dict):
            continue
        for name in dependencies:
            if not isinstance(name, str):
                continue
            ancestor = lock_path
            while True:
                candidate = (ancestor.rstrip("/") + "/node_modules/" + name).lstrip("/") if ancestor else "node_modules/" + name
                if candidate in ids:
                    builder.edge(ids[lock_path], ids[candidate], "depends_on", rel)
                    break
                if "/node_modules/" in ancestor:
                    ancestor = ancestor.rsplit("/node_modules/", 1)[0]
                elif ancestor.startswith("node_modules/"):
                    ancestor = ""
                else:
                    break
    root = packages.get("")
    if isinstance(root, dict):
        for group in ("dependencies", "devDependencies", "optionalDependencies"):
            entries = root.get(group, {})
            if isinstance(entries, dict):
                for name in entries:
                    candidate = "node_modules/" + name if isinstance(name, str) else ""
                    if candidate in ids:
                        project = builder.node("project:npm:" + rel.rsplit("/", 1)[0], "project", "npm project", path=rel)
                        builder.edge(project, ids[candidate], "declares_dependency", rel)
                        declared_id = "pkg:npm/" + name.lower() + "@declared"
                        if declared_id in builder.nodes:
                            builder.edge(declared_id, ids[candidate], "resolves_to", rel)
    builder.supported_sources.add(rel)


def _scan_python(path: Path, builder: _Builder, text: str) -> None:
    rel = path.relative_to(builder.root).as_posix()
    try:
        tree = ast.parse(text, filename=rel)
    except SyntaxError:
        builder.parse_errors.append({"path": rel, "reason": "invalid_python_syntax"})
        return
    source = builder.source_node(rel)
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        function = node.func.attr if isinstance(node.func, ast.Attribute) else None
        if function != "from_pretrained":
            continue
        first = node.args[0] if node.args else None
        if not isinstance(first, ast.Constant) or not isinstance(first.value, str):
            continue
        model_id = _safe_name(first.value, 160)
        if not model_id or not re.fullmatch(r"[A-Za-z0-9._/-]{1,160}", model_id):
            continue
        identifier = "model:" + _digest(model_id)[:20]
        model = builder.node(identifier, "model-reference", model_id, provenance="unverified", sources=[rel])
        builder.edge(source, model, "references_model", rel, getattr(node, "lineno", None))
        builder.source_files.add(rel)
        builder.supported_sources.add(rel)
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        for keyword in node.keywords:
            if keyword.arg not in {"model", "model_name"} or not isinstance(keyword.value, ast.Constant) or not isinstance(keyword.value.value, str):
                continue
            model_id = _safe_name(keyword.value.value, 160)
            if not model_id or not re.fullmatch(r"[A-Za-z0-9._/-]{1,160}", model_id):
                continue
            identifier = "model:" + _digest(model_id)[:20]
            model = builder.node(identifier, "model-reference", model_id, provenance="unverified", sources=[rel])
            builder.edge(source, model, "references_model", rel, getattr(node, "lineno", None))
            builder.source_files.add(rel)
            builder.supported_sources.add(rel)


def _scan_docker(path: Path, builder: _Builder, text: str) -> None:
    rel = path.relative_to(builder.root).as_posix()
    source = builder.source_node(rel)
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        match = re.match(r"(?i)^FROM\s+(?:--platform=\S+\s+)?([^\s]+)", line)
        if match:
            image = match.group(1)
            if image.lower() == "scratch" or image.startswith("$"):
                continue
            safe_image = _safe_name(image, 180)
            if not safe_image or "@" in safe_image and not re.search(r"@sha256:[a-f0-9]{64}$", safe_image):
                builder.unsupported.append({"path": rel, "reason": "unsafe_or_unrecognized_image_reference_omitted"})
                continue
            node_id = "container-image:" + _digest(safe_image)[:20]
            image_node = builder.node(node_id, "container-image", safe_image, digest_pinned="@sha256:" in safe_image, sources=[rel])
            builder.edge(source, image_node, "uses_base_image", rel, number)
            if "@sha256:" not in safe_image:
                builder.finding(
                    rule="container.base_image_not_digest_pinned", severity="low",
                    title="Container base image is not digest-pinned",
                    explanation="A tag or untagged image reference can resolve to different image content over time.",
                    component=image_node, path=rel, line=number,
                    evidence={"image_reference": safe_image},
                    remediation="Pin the base image to a reviewed sha256 digest and update it deliberately.",
                    limitation="This checks reference form only; it does not inspect image contents or prove that a tag changed.",
                )
        user = re.match(r"(?i)^USER\s+(root|0)(?:\s|$)", line)
        if user:
            builder.finding(
                rule="container.explicit_root_user", severity="medium",
                title="Container explicitly selects the root user",
                explanation="This instruction selects UID 0 for subsequent container processes.",
                component=None, path=rel, line=number, evidence={"instruction": "USER root"},
                remediation="Use a dedicated non-root runtime user when the workload permits it.",
                limitation="This reports an explicit Dockerfile instruction; build stages, entrypoints, and runtime overrides are not resolved.",
            )
    builder.supported_sources.add(rel)


def _scan_workflow(path: Path, builder: _Builder, text: str) -> None:
    rel = path.relative_to(builder.root).as_posix()
    lines = text.splitlines()
    source = builder.source_node(rel)
    pull_request_target = any(
        re.match(r"\s*pull_request_target\s*:", line)
        or re.match(r"\s*(?:on|['\"]on['\"])\s*:\s*(?:\[\s*)?pull_request_target(?:\s*(?:,|\])?\s*(?:#.*)?$)", line)
        for line in lines
    )
    for number, raw in enumerate(lines, 1):
        match = re.match(r"\s*(?:-\s*)?uses:\s*['\"]?([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)@([^\s'\"]+)", raw)
        if match:
            action, ref = match.groups()
            if not re.fullmatch(r"[a-fA-F0-9]{40}", ref):
                safe_ref = _safe_name(ref, 100)
                if safe_ref is None:
                    builder.unsupported.append({"path": rel, "reason": "unsafe_action_reference_omitted"})
                    continue
                component = builder.node("ci-action:" + action + "@" + safe_ref, "ci-action", action, reference=safe_ref, sources=[rel])
                builder.edge(source, component, "uses_action", rel, number)
                builder.finding(
                    rule="ci.action_ref_not_commit_pinned", severity="low",
                    title="Workflow action is not pinned to a commit SHA",
                    explanation="The workflow references an action by a tag or branch, which its publisher may move.",
                    component=component, path=rel, line=number,
                    evidence={"action": action, "ref": safe_ref},
                    remediation="Pin the action to a reviewed full commit SHA and track updates explicitly.",
                    limitation="This identifies mutable-reference potential; it does not assert that the action is compromised.",
                )
        if re.match(r"\s*permissions:\s*write-all\s*(?:#.*)?$", raw):
            builder.finding(
                rule="ci.permissions_write_all", severity="medium",
                title="Workflow grants write-all permissions",
                explanation="The workflow explicitly grants write permissions across GitHub token scopes.",
                component=None, path=rel, line=number, evidence={"setting": "permissions: write-all"},
                remediation="Set the minimum required token permissions at workflow or job scope.",
                limitation="The scanner does not resolve repository, organization, or event-specific permission overrides.",
            )
    if pull_request_target:
        for number, raw in enumerate(lines, 1):
            if re.search(r"\bref:\s*\$\{\{\s*github\.event\.pull_request\.(?:head\.)?sha\s*\}\}", raw):
                builder.finding(
                    rule="ci.pull_request_target_checks_out_contributor_revision", severity="high",
                    title="Privileged pull_request_target workflow checks out a contributor revision",
                    explanation="A pull_request_target workflow can receive a privileged token; checking out the pull request revision can expose later steps to contributor-controlled code.",
                    component=None, path=rel, line=number,
                    evidence={"trigger": "pull_request_target", "checkout_ref": "pull_request_head_sha"},
                    remediation="Avoid running contributor-controlled code in a privileged pull_request_target job; use pull_request or isolate the checkout and remove secrets and write permissions.",
                    confidence="medium",
                    limitation="This is a line-pattern check, not a full YAML or workflow control-flow analysis; confirm the event, token, and subsequent steps manually.",
                )
                break
    builder.supported_sources.add(rel)


def _safe_mcp_endpoint(value: str) -> str | None:
    from urllib.parse import urlsplit

    try:
        parsed = urlsplit(value)
        host = parsed.hostname
        if parsed.scheme not in {"https", "http"} or not host:
            return None
        target = f"{parsed.scheme}://{host}" + (f":{parsed.port}" if parsed.port else "")
        return _safe_name(target, 180)
    except ValueError:
        return None


def _scan_mcp(path: Path, builder: _Builder, document: Any) -> None:
    rel = path.relative_to(builder.root).as_posix()
    servers = document.get("mcpServers") if isinstance(document, dict) else None
    if not isinstance(servers, dict):
        builder.unsupported.append({"path": rel, "reason": "mcpServers_object_missing"})
        return
    source = builder.source_node(rel)
    for name, config in servers.items():
        safe_server = _safe_name(name, 100)
        if not safe_server or not isinstance(config, dict):
            builder.unsupported.append({"path": rel, "reason": "invalid_mcp_server_entry"})
            continue
        command = config.get("command")
        endpoint = config.get("url")
        if isinstance(command, str) and command.strip():
            target, transport = Path(command.strip().replace("\\", "/")).name, "stdio"
        elif isinstance(endpoint, str):
            target, transport = _safe_mcp_endpoint(endpoint), "http"
        else:
            target, transport = None, "unknown"
        if transport == "stdio" and target is not None:
            target = _safe_name(target, 100)
        server_id = "mcp-server:" + _digest({"path": rel, "name": safe_server})[:20]
        server = builder.node(server_id, "mcp-server", safe_server, transport=transport, target=target, sources=[rel], provenance="configuration_only")
        builder.edge(source, server, "configures_mcp_server", rel)
    builder.supported_sources.add(rel)


def scan_repository(repository: str | Path) -> dict[str, Any]:
    """Inventory supported repository artifacts and emit deterministic findings.

    The root must be explicit. Scanning is bounded to 20,000 files and 5 MiB per
    candidate; symlinks and common generated directories are not followed.
    """
    root = Path(repository).expanduser().resolve()
    if not root.exists() or not root.is_dir():
        raise ScanError("repository path must be an existing directory")
    builder = _Builder(root)
    candidates = _walk(root, builder)
    if not candidates:
        builder.unsupported.append({"path": ".", "reason": "no_supported_repository_files_found"})
    for path in candidates:
        rel = path.relative_to(root).as_posix()
        name = path.name.lower()
        if path.suffix.lower() == ".py":
            text = _read_text(path, builder)
            if text is not None:
                _scan_python(path, builder, text)
            continue
        if name == "requirements.txt" or (name.startswith("requirements-") and name.endswith(".txt")):
            text = _read_text(path, builder)
            if text is not None:
                _scan_requirements(path, builder, text)
            continue
        if name.endswith(".in") or name == "pipfile":
            builder.unsupported.append({"path": rel, "reason": "dependency_input_format_not_supported"})
            continue
        if name in {"dockerfile", "containerfile"} or name.startswith(("dockerfile.", "containerfile.")):
            text = _read_text(path, builder)
            if text is not None:
                _scan_docker(path, builder, text)
            continue
        if rel.startswith(".github/workflows/") and name.endswith((".yml", ".yaml")):
            text = _read_text(path, builder)
            if text is not None:
                _scan_workflow(path, builder, text)
            continue
        if name in {".mcp.json", "mcp.json"}:
            text = _read_text(path, builder)
            if text is not None:
                try:
                    _scan_mcp(path, builder, json.loads(text))
                except json.JSONDecodeError:
                    builder.parse_errors.append({"path": rel, "reason": "invalid_json"})
            continue
        if name in {"pyproject.toml", "uv.lock", "poetry.lock"}:
            if name == "pyproject.toml" and tomllib is None:
                builder.unsupported.append({"path": rel, "reason": "TOML parsing requires Python 3.11 or newer"})
                continue
            try:
                raw = path.read_bytes()
                if name == "pyproject.toml":
                    _scan_pyproject(path, builder, raw)
                else:
                    document = tomllib.loads(raw.decode("utf-8-sig"))
                    rel_lock = rel
                    packages = document.get("package", [])
                    package_ids: dict[tuple[str, str], str] = {}
                    packages_by_name: dict[str, list[tuple[str, str]]] = {}
                    if isinstance(packages, list):
                        for package in packages:
                            if not isinstance(package, dict) or not isinstance(package.get("name"), str):
                                continue
                            version = package.get("version") if isinstance(package.get("version"), str) else ""
                            package_id = builder.package_node("pypi", package["name"], version or None, rel_lock, direct=False, group="lockfile")
                            key = (package["name"].lower(), version)
                            package_ids[key] = package_id
                            packages_by_name.setdefault(package["name"].lower(), []).append((version, package_id))
                        for package in packages:
                            if not isinstance(package, dict) or not isinstance(package.get("name"), str):
                                continue
                            source_version = package.get("version") if isinstance(package.get("version"), str) else ""
                            source_id = package_ids.get((package["name"].lower(), source_version))
                            deps = package.get("dependencies", [])
                            requirements: list[tuple[str, str]] = []
                            if isinstance(deps, list):
                                requirements = [(item["name"], str(item.get("version", ""))) for item in deps if isinstance(item, dict) and isinstance(item.get("name"), str)]
                            elif isinstance(deps, dict):
                                requirements = [(dep_name, str(spec)) for dep_name, spec in deps.items() if isinstance(dep_name, str)]
                            for dep_name, spec in requirements:
                                choices = packages_by_name.get(dep_name.lower(), [])
                                exact = re.sub(r"^===?", "", spec).strip() if spec.startswith(("==", "=")) else spec if _specifier_pinned(spec) else ""
                                matches = [item for item in choices if item[0] == exact] if exact else choices
                                if source_id and len(matches) == 1:
                                    builder.edge(source_id, matches[0][1], "depends_on", rel_lock)
                                elif source_id and len(matches) > 1:
                                    builder.unsupported.append({"path": rel_lock, "reason": "ambiguous_locked_dependency_version"})
                    if not isinstance(packages, list):
                        builder.unsupported.append({"path": rel, "reason": "unsupported_python_lockfile_shape"})
                    else:
                        builder.supported_sources.add(rel_lock)
            except (OSError, UnicodeError):
                builder.parse_errors.append({"path": rel, "reason": "unreadable_or_invalid_encoding"})
            except ValueError:
                builder.parse_errors.append({"path": rel, "reason": "invalid_toml"})
            continue
        if name in {"package.json", "package-lock.json", "pipfile.lock"}:
            text = _read_text(path, builder)
            if text is None:
                continue
            try:
                document = json.loads(text)
            except json.JSONDecodeError:
                builder.parse_errors.append({"path": rel, "reason": "invalid_json"})
                continue
            if name == "package.json":
                _scan_package_json(path, builder, document)
            elif name == "package-lock.json":
                _scan_package_lock(path, builder, document)
            else:
                _scan_pipfile_lock(path, builder, document)

    for package_key, declared_ids in builder.declared_packages.items():
        locked_ids = builder.locked_packages.get(package_key, set())
        if len(locked_ids) == 1:
            locked_id = next(iter(locked_ids))
            for declared_id in declared_ids:
                if declared_id != locked_id:
                    source_path = next(iter(builder.nodes[declared_id].get("sources", [])), ".")
                    builder.edge(declared_id, locked_id, "resolves_to", source_path)
        elif len(locked_ids) > 1:
            for declared_id in declared_ids:
                source_path = next(iter(builder.nodes[declared_id].get("sources", [])), ".")
                builder.unsupported.append({"path": source_path, "reason": "multiple_locked_versions_no_explicit_resolution"})

    known_unsupported = {
        "yarn.lock": "Yarn lockfile parsing is not supported",
        "pnpm-lock.yaml": "pnpm lockfile parsing is not supported",
        "bun.lockb": "binary Bun lockfile parsing is not supported",
        "Pipfile": "Pipfile declarations are not supported; Pipfile.lock is supported",
    }
    for path in candidates:
        reason = known_unsupported.get(path.name)
        if reason:
            builder.unsupported.append({"path": path.relative_to(root).as_posix(), "reason": reason})

    if not builder.source_files:
        builder.source_files.update(builder.supported_sources)
    nodes = sorted(builder.nodes.values(), key=lambda item: item["id"])
    edges = sorted(builder.edges.values(), key=lambda item: (item["source"], item["target"], item["type"], item["location"]["path"], item["location"]["line"] or 0))
    findings = sorted(builder.findings.values(), key=lambda item: (item["severity"], item["rule_id"], item["location"]["path"], item["location"]["line"] or 0, item["id"]))
    parse_errors = sorted(builder.parse_errors, key=lambda item: (item["path"], item["reason"]))
    unsupported = sorted({(item["path"], item["reason"]) for item in builder.unsupported})
    skipped = sorted({(item["path"], item["reason"]) for item in builder.skipped})
    severity_counts = {severity: sum(f["severity"] == severity for f in findings) for severity in ("critical", "high", "medium", "low", "info")}
    content = {"nodes": nodes, "edges": edges, "findings": findings, "parse_errors": parse_errors, "unsupported": unsupported, "skipped": skipped}
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    report = {
        "schema": REPORT_SCHEMA,
        "scanner_version": SCANNER_VERSION,
        "scanned_at": now,
        "scan_fingerprint": _digest(content),
        "repository": {"name": _safe_name(root.name, 160) or "repository"},
        "summary": {"files_examined": len(candidates), "source_files_with_evidence": len(builder.source_files), "node_count": len(nodes), "edge_count": len(edges), "finding_count": len(findings), "findings_by_severity": severity_counts},
        "coverage": {"supported_sources": sorted(builder.supported_sources), "unsupported": [{"path": path, "reason": reason} for path, reason in unsupported], "parse_errors": parse_errors, "skipped": [{"path": path, "reason": reason} for path, reason in skipped], "limits": {"max_file_bytes": MAX_FILE_BYTES, "max_candidate_files": MAX_FILES, "follows_symlinks": False}},
        "nodes": nodes,
        "edges": edges,
        "findings": findings,
        "runtime_relationships": {"status": "unknown", "reason": "Static repository evidence is not linked to a Runflect trace, tool call, or policy scenario unless an application records an explicit stable identifier; this scanner does not infer that relationship."},
        "limitations": ["No network access or advisory database is used; findings are deterministic static rules, not vulnerability matches.", "Dependency installation, transitive resolution, code reachability, runtime use, model ownership, provenance, and exploitability are not verified.", "YAML checks are line-pattern checks and do not implement complete GitHub Actions semantics.", "Ignore handling supports common .gitignore glob patterns; nested negation of a parent-excluded directory is not reconstructed."],
    }
    return report


def write_report(report: dict[str, Any], destination: str | Path) -> None:
    """Write a full JSON report; parent directories are not created implicitly."""
    path = Path(destination).expanduser()
    serialized = json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    path.write_text(serialized, encoding="utf-8")

