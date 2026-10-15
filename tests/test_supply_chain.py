from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from runflect import cli
from runflect.supply_chain import REPORT_SCHEMA, scan_repository, write_report


class SupplyChainScanTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="runflect-scan-test-")
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def write(self, relative: str, content: str | bytes) -> Path:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content if isinstance(content, bytes) else content.encode("utf-8"))
        return path

    def test_python_and_npm_inventory_have_evidence_backed_edges(self):
        self.write("pyproject.toml", '''[project]
name = "sample"
dependencies = ["langgraph>=1.2.14", "requests==2.31.0"]
''')
        self.write("web/package.json", json.dumps({
            "name": "sample-web", "dependencies": {"react": "^19.0.0"},
        }))
        self.write("web/package-lock.json", json.dumps({
            "name": "sample-web", "lockfileVersion": 3,
            "packages": {
                "": {"name": "sample-web", "dependencies": {"react": "^19.0.0"}},
                "node_modules/react": {"name": "react", "version": "19.0.0", "dependencies": {"scheduler": "^0.25.0"}},
                "node_modules/scheduler": {"name": "scheduler", "version": "0.25.0"},
            },
        }))
        report = scan_repository(self.root)
        self.assertEqual(report["schema"], REPORT_SCHEMA)
        self.assertEqual(report["runtime_relationships"]["status"], "unknown")
        self.assertTrue(any(node.get("category") == "ai-framework" and node["name"] == "langgraph" for node in report["nodes"]))
        types = {edge["type"] for edge in report["edges"]}
        self.assertIn("declares_dependency", types)
        self.assertIn("resolves_to", types)
        self.assertIn("depends_on", types)
        finding = next(f for f in report["findings"] if f["component_id"] == "pkg:pypi/langgraph@declared")
        self.assertEqual(finding["rule_id"], "dependency.not_exactly_pinned")
        self.assertEqual(finding["location"]["path"], "pyproject.toml")

    def test_normalized_package_identity_merges_aliases_with_one_stable_id(self):
        self.write("requirements.txt", "Foo_Bar>=1\nfoo-bar==2.0.0\n")
        report = scan_repository(self.root)
        matching = [node for node in report["nodes"] if node["id"].startswith("pkg:pypi/foo-bar@")]
        self.assertEqual({node["id"] for node in matching}, {"pkg:pypi/foo-bar@declared"})
        declared = next(node for node in matching if node["id"].endswith("@declared"))
        self.assertEqual(declared["name"], "foo-bar")
        self.assertEqual(declared["sources"], ["requirements.txt"])

    def test_conflicting_identity_hash_collision_fails_closed(self):
        from unittest.mock import patch
        from runflect.supply_chain import ScanError

        self.write("Dockerfile", "FROM alpine:3.20\nFROM debian:12\n")
        with patch("runflect.supply_chain._digest", return_value="a" * 64):
            with self.assertRaisesRegex(ScanError, "component identifier collision"):
                scan_repository(self.root)

    def test_static_container_and_workflow_rules_include_bounded_evidence(self):
        self.write("Dockerfile", "FROM python:latest\nUSER root\n")
        self.write(".github/workflows/build.yml", """name: build
on: pull_request_target
permissions: write-all
jobs:
  build:
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
""")
        report = scan_repository(self.root)
        rules = {finding["rule_id"] for finding in report["findings"]}
        self.assertTrue({"container.base_image_not_digest_pinned", "container.explicit_root_user", "ci.action_ref_not_commit_pinned", "ci.permissions_write_all", "ci.pull_request_target_checks_out_contributor_revision"}.issubset(rules), rules)
        self.assertTrue(all(finding["location"]["line"] for finding in report["findings"]))
        self.assertTrue(all(finding["limitations"] for finding in report["findings"]))

    def test_ignored_directories_and_gitignore_paths_are_skipped(self):
        self.write(".gitignore", "private/\n*.generated\n")
        self.write("private/pyproject.toml", '[project]\ndependencies=["secretlib>=1"]\n')
        self.write(".venv/pyproject.toml", '[project]\ndependencies=["venvlib>=1"]\n')
        self.write(".aws/pyproject.toml", '[project]\ndependencies=["credentiallib>=1"]\n')
        self.write("cache.generated", "FROM sample:latest\n")
        self.write("pyproject.toml", '[project]\nname="clean"\n')
        report = scan_repository(self.root)
        self.assertEqual(report["summary"]["files_examined"], 1)
        self.assertNotIn("secretlib", json.dumps(report))
        self.assertNotIn("venvlib", json.dumps(report))
        self.assertNotIn("credentiallib", json.dumps(report))
        skipped = {item["path"] for item in report["coverage"]["skipped"]}
        self.assertIn("private", skipped)
        self.assertIn(".venv", skipped)
        self.assertIn(".aws", skipped)

    def test_model_and_mcp_inventory_omits_arbitrary_arguments_and_credentials(self):
        self.write("app.py", '''from transformers import AutoModel
model = AutoModel.from_pretrained("org/model-v1")
client = Client(model="gpt-example", api_key="sk-THISSECRETKEYMUSTNOTAPPEAR123")
''')
        self.write(".mcp.json", json.dumps({"mcpServers": {
            "safe-server": {"command": "npx", "args": ["--token", "PRIVATE_MCP_TOKEN"], "env": {"TOKEN": "PRIVATE_ENV_TOKEN"}},
            "remote": {"url": "https://example.test/mcp?token=PRIVATE_URL_TOKEN"},
        }}))
        report = scan_repository(self.root)
        rendered = json.dumps(report)
        self.assertIn("org/model-v1", rendered)
        self.assertIn("gpt-example", rendered)
        self.assertIn("example.test", rendered)
        for secret in ("THISSECRETKEY", "PRIVATE_MCP_TOKEN", "PRIVATE_ENV_TOKEN", "PRIVATE_URL_TOKEN"):
            self.assertNotIn(secret, rendered)
        models = [node for node in report["nodes"] if node["kind"] == "model-reference"]
        self.assertEqual(len(models), 2)
        self.assertTrue(all(node["provenance"] == "unverified" for node in models))

    def test_malformed_manifests_are_reported_and_fingerprint_is_repeatable(self):
        self.write("pyproject.toml", "[project\nname = 'broken'\n")
        self.write("package.json", "{broken")
        first = scan_repository(self.root)
        second = scan_repository(self.root)
        self.assertEqual(first["scan_fingerprint"], second["scan_fingerprint"])
        self.assertEqual({item["reason"] for item in first["coverage"]["parse_errors"]}, {"invalid_toml", "invalid_json"})
        destination = self.root / "out.json"
        write_report(first, destination)
        self.assertEqual(json.loads(destination.read_text(encoding="utf-8"))["schema"], REPORT_SCHEMA)

    def test_cli_has_stable_findings_threshold_and_invalid_path_codes(self):
        self.write("Dockerfile", "FROM alpine:latest\n")
        output = self.root / "report.json"
        with patch("sys.stdout"):
            default_status = cli.main(["supply-chain", "scan", str(self.root), "--output", str(output)])
        self.assertEqual(default_status, 0)
        self.assertTrue(output.exists())
        with patch("sys.stdout"):
            fail_status = cli.main(["supply-chain", "scan", str(self.root), "--fail-on", "low", "--json"])
        self.assertEqual(fail_status, 1)
        with patch("sys.stderr"):
            invalid_status = cli.main(["supply-chain", "scan", str(self.root / "missing")])
        self.assertEqual(invalid_status, 2)

    def test_unsafe_url_and_unsupported_lockfile_are_not_echoed_as_secrets(self):
        self.write(".mcp.json", '{"mcpServers":{"remote":{"url":"https://user:PRIVATE_PASS@example.test/mcp?token=PRIVATE_QUERY"}}}')
        self.write("pnpm-lock.yaml", "lockfileVersion: '9.0'\n")
        self.write("package.json", json.dumps({"dependencies": {"customdep": "git+https://user:password=PRIVATE_DEPENDENCY_SECRET@example.test/repo.git"}}))
        report = scan_repository(self.root)
        rendered = json.dumps(report)
        self.assertNotIn("PRIVATE_PASS", rendered)
        self.assertNotIn("PRIVATE_QUERY", rendered)
        self.assertNotIn("PRIVATE_DEPENDENCY_SECRET", rendered)
        self.assertIn("pnpm-lock.yaml", rendered)
        self.assertIn("example.test", rendered)


if __name__ == "__main__":
    unittest.main()
