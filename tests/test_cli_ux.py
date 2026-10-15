from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from runflect import run
from runflect import storage
from runflect.cli import main
from runflect.terminal import color_enabled


class TerminalHelpersTests(unittest.TestCase):
    def test_color_is_disabled_for_no_color_dumb_and_redirected_output(self):
        stream = io.StringIO()
        with patch.dict(os.environ, {"NO_COLOR": "", "TERM": "xterm"}, clear=False):
            self.assertFalse(color_enabled(stream))
            self.assertFalse(color_enabled(stream, no_color=True))
        with patch.dict(os.environ, {"TERM": "dumb"}, clear=False):
            self.assertFalse(color_enabled(stream))


class CliHomepageTests(unittest.TestCase):
    def invoke(self, args):
        output = io.StringIO()
        error = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(error):
            code = main(args)
        return code, output.getvalue(), error.getvalue()

    def test_missing_database_homepage_is_truthful_and_does_not_create_it(self):
        with tempfile.TemporaryDirectory() as directory:
            db = Path(directory) / "missing.sqlite3"
            code, output, _ = self.invoke(["--db", str(db)])
            self.assertEqual(code, 0)
            self.assertIn("No trace database yet", output)
            self.assertIn("python examples/quickstart.py", output)
            self.assertFalse(db.exists())
            code, output, _ = self.invoke(["--db", str(db), "--json"])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(output)["database_state"], "missing")
            self.assertFalse(db.exists())

    def test_corrupt_database_and_permission_failures_are_not_misreported_as_missing(self):
        with tempfile.TemporaryDirectory() as directory:
            db = Path(directory) / "corrupt.sqlite3"
            db.write_text("not a sqlite database", encoding="utf-8")
            code, output, _ = self.invoke(["--db", str(db), "--json"])
            self.assertEqual(code, 1)
            self.assertEqual(json.loads(output)["database_state"], "error")
            with patch.object(Path, "stat", side_effect=PermissionError("denied")):
                code, _, error = self.invoke(["list", "--db", str(db)])
            self.assertEqual(code, 1)
            self.assertIn("denied", error)

    def test_empty_and_available_database_states_use_persisted_data(self):
        with tempfile.TemporaryDirectory() as directory:
            db = Path(directory) / "traces.sqlite3"
            with storage.connection(db):
                pass
            code, output, _ = self.invoke(["--db", str(db), "--json"])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(output)["database_state"], "empty")
            with run("real-run", db_path=db) as execution:
                with execution.span("root"):
                    pass
            code, output, _ = self.invoke(["--db", str(db), "--json"])
            body = json.loads(output)
            self.assertEqual(code, 0)
            self.assertEqual(body["database_state"], "available")
            self.assertEqual(body["run_count"], 1)
            self.assertEqual(body["recent_runs"][0]["name"], "real-run")


class CliTraceCommandsTests(unittest.TestCase):
    def invoke(self, args):
        output = io.StringIO()
        error = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(error):
            code = main(args)
        return code, output.getvalue(), error.getvalue()

    def test_list_pagination_filters_and_json_are_consistent(self):
        with tempfile.TemporaryDirectory() as directory:
            db = Path(directory) / "traces.sqlite3"
            for name in ("alpha", "beta"):
                with run(name, db_path=db):
                    pass
            try:
                with run("bad", db_path=db):
                    raise ValueError("fixture")
            except ValueError:
                pass
            code, output, error = self.invoke(["--json", "list", "--db", str(db), "--status", "ok", "--limit", "1"])
            self.assertEqual(code, 0, error)
            page = json.loads(output)
            self.assertEqual(page["total"], 2)
            self.assertEqual(len(page["runs"]), 1)
            self.assertEqual(page["next_offset"], 1)
            code, output, _ = self.invoke(["list", "--db", str(db), "--name", "bad", "--json"])
            self.assertEqual(code, 0)
            self.assertEqual([row["name"] for row in json.loads(output)["runs"]], ["bad"])

    def test_show_displays_nested_safe_evidence_and_json_redacts_legacy_payload(self):
        with tempfile.TemporaryDirectory() as directory:
            db = Path(directory) / "traces.sqlite3"
            with run("nested", db_path=db) as execution:
                with execution.span("agent") as parent:
                    with execution.span("tool", input={"api_key": "synthetic-secret", "query": "safe"}) as child:
                        child.set_output({"result": "done"})
            code, output, _ = self.invoke(["show", execution.run_id, "--db", str(db)])
            self.assertEqual(code, 0)
            self.assertIn("RUN ", output)
            self.assertIn("tool", output)
            self.assertIn("[REDACTED]", output)
            self.assertNotIn("synthetic-secret", output)
            code, output, _ = self.invoke(["show", execution.run_id, "--db", str(db), "--json"])
            body = json.loads(output)
            self.assertEqual(code, 0)
            self.assertEqual(len(body["spans"]), 2)
            self.assertEqual(body["spans"][1]["input"]["api_key"], "[REDACTED]")

    def test_missing_database_and_invalid_bounds_have_expected_nonzero_codes(self):
        with tempfile.TemporaryDirectory() as directory:
            code, output, error = self.invoke(["list", "--db", str(Path(directory) / "none.sqlite3")])
            self.assertEqual(code, 2)
            self.assertIn("No trace database found", error)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as raised:
            main(["list", "--limit", "0"])
        self.assertEqual(raised.exception.code, 2)


class CliEntrypointTests(unittest.TestCase):
    def test_module_version_and_all_help_levels_exit_cleanly(self):
        commands = [
            ["--version"], ["--help"], ["list", "--help"], ["show", "--help"],
            ["policy", "--help"], ["policy", "validate", "--help"], ["policy", "import", "--help"],
            ["policy", "history", "--help"], ["policy", "activate", "--help"],
            ["policy", "evaluate", "--help"], ["bench", "--help"],
            ["bench", "run", "--help"], ["bench", "baseline", "--help"],
            ["bench", "baseline", "save", "--help"],
            ["bench", "compare", "--help"], ["security", "--help"],
            ["security", "validate", "--help"], ["security", "run", "--help"], ["supply-chain", "--help"],
            ["supply-chain", "scan", "--help"],
        ]
        for command in commands:
            result = subprocess.run([sys.executable, "-m", "runflect", *command],
                                    capture_output=True, text=True, check=False)
            with self.subTest(command=command):
                self.assertEqual(result.returncode, 0, result.stderr)
                if command == ["--version"]:
                    self.assertIn("runflect 0.1.0", result.stdout)
        self.assertIn("Examples:", subprocess.run([sys.executable, "-m", "runflect", "--help"],
                            capture_output=True, text=True, check=True).stdout)

    def test_invalid_command_suggests_nearest_group_and_verbose_keeps_json_clean(self):
        invalid = subprocess.run([sys.executable, "-m", "runflect", "polcy"],
                                 capture_output=True, text=True, check=False)
        self.assertEqual(invalid.returncode, 2)
        self.assertIn("Did you mean 'policy'?", invalid.stderr)
        verbose = subprocess.run([sys.executable, "-m", "runflect", "--verbose", "--json"],
                                 capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(verbose.stdout)["database_state"], "missing")
        self.assertIn("command=home", verbose.stderr)

    def test_quiet_suppresses_success_and_json_remains_valid(self):
        with tempfile.TemporaryDirectory() as directory:
            missing_db = Path(directory) / "missing.sqlite3"
            result = subprocess.run([sys.executable, "-m", "runflect", "--quiet", "--db", str(missing_db)],
                                    capture_output=True, text=True, check=False)
            # The homepage uses the configured path read-only and does not create it.
            self.assertEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "")
            self.assertFalse(missing_db.exists())
        validation = Path(__file__).parents[1] / "examples" / "policies" / "support-tools.json"
        result = subprocess.run([sys.executable, "-m", "runflect", "--quiet", "policy", "validate", str(validation)],
                                capture_output=True, text=True, check=True)
        self.assertEqual(result.stdout, "")
        with tempfile.TemporaryDirectory() as directory:
            db = Path(directory) / "empty.sqlite3"
            with storage.connection(db):
                pass
            result = subprocess.run([sys.executable, "-m", "runflect", "--json", "list", "--db", str(db)],
                                    capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["database_state"], "empty")
            self.assertNotIn("\x1b[", result.stdout)


if __name__ == "__main__":
    unittest.main()
