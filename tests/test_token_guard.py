import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import main


class TokenGuardTests(unittest.TestCase):
    def test_file_and_function_warnings_use_strict_thresholds(self):
        with (
            patch.object(main, "TOKEN_GUARD_MAX_FILE_LINES", 250),
            patch.object(main, "TOKEN_GUARD_MAX_FUNCTION_LINES", 60),
        ):
            file_at_limit = "# line\n" * 250
            file_over_limit = "# line\n" * 251
            self.assertEqual(main.token_guard_warnings(file_at_limit), [])
            self.assertEqual(
                main.token_guard_warnings(file_over_limit),
                [
                    "[Token Guard] file has 251 lines (limit 250); "
                    "consider splitting it."
                ],
            )

            function_at_limit = "def small():\n" + "    pass\n" * 59
            function_over_limit = "async def large():\n" + "    await work()\n" * 60
            self.assertEqual(main.token_guard_warnings(function_at_limit), [])
            self.assertEqual(
                main.token_guard_warnings(function_over_limit),
                [
                    "[Token Guard] function large has 61 lines (limit 60); "
                    "consider extracting it."
                ],
            )

    def test_syntax_invalid_source_keeps_file_warning_advisory(self):
        source = "def broken(:\n" + "pass\n" * 250
        with patch.object(main, "TOKEN_GUARD_MAX_FILE_LINES", 250):
            self.assertEqual(
                main.token_guard_warnings(source),
                [
                    "[Token Guard] file has 251 lines (limit 250); "
                    "consider splitting it."
                ],
            )

    def test_load_save_and_diff_display_warnings_without_blocking(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            inspected = root / "inspected.py"
            inspected.write_text("# source\n" * 251, encoding="utf-8")
            script = root / "workspace_script.py"
            output = io.StringIO()
            console = main.Console(file=output, width=100, color_system=None)
            assistant = main.CodingAssistant()
            with (
                patch.object(main, "WORKSPACE_DIR", directory),
                patch.object(main, "SCRIPT_PATH", script),
                patch.object(main, "CONSOLE", console),
            ):
                main._load_script(assistant, "inspected.py")
                self.assertTrue(script.exists())
                main._handle_diff_command(assistant)

                script.write_text(
                    "def large():\n" + "    pass\n" * 60,
                    encoding="utf-8",
                )
                main._save_working_script("saved.py", assistant)

            displayed = output.getvalue()
            self.assertGreaterEqual(displayed.count("[Token Guard]"), 4)
            self.assertIn("file has 251 lines (limit 250)", displayed)
            self.assertIn("function large has 61 lines (limit 60)", displayed)
            self.assertTrue((root / "saved.py").exists())


class MaxLinesSpecTests(unittest.TestCase):
    def test_max_lines_normalizes_positive_integer_and_rejects_malformed(self):
        self.assertEqual(main.normalize_spec_rule(" max_lines: 005 "), "max_lines:5")
        for rule in (
            "max_lines:",
            "max_lines",
            "max_lines:0",
            "max_lines:-1",
            "max_lines:1.5",
            "max_lines:many",
            "max_lines:5 extra",
        ):
            with self.subTest(rule=rule):
                with self.assertRaisesRegex(main.AssistantError, "positive integer"):
                    main.normalize_spec_rule(rule)

    def test_validator_reports_exact_file_line_contract(self):
        violation = "max_lines:2 — file has 3 lines (limit 2)"
        self.assertEqual(
            main.validate_script_specs("one\ntwo\nthree\n", ["max_lines:2"]),
            [violation],
        )
        self.assertEqual(
            main.validate_script_specs("one\ntwo\n", ["max_lines:2"]),
            [],
        )

    def test_line_contract_accepts_candidate_after_bounded_repair(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            assistant = Mock()
            assistant.active_specs = ["max_lines:1"]
            with (
                patch.object(main, "SCRIPT_PATH", root / "workspace_script.py"),
                patch.object(main, "AUDIT_LEDGER_PATH", root / "audit.jsonl"),
                patch.object(main, "AUDIT_HEAD_PATH", root / "audit.head"),
                patch.object(main, "_request_spec_fix", return_value="valid\n") as repair,
                patch.object(main.CONSOLE, "print"),
            ):
                result = main._ensure_spec_compliance(assistant, "too\nmany\n")

            self.assertEqual(result, "valid\n")
            repair.assert_called_once()
            self.assertIn(
                "max_lines:1 — file has 2 lines (limit 1)",
                repair.call_args.args[2],
            )

    def test_failed_line_contract_never_saves_or_offers_candidate_to_run(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            assistant = Mock()
            assistant.active_specs = ["max_lines:1"]
            candidate = "first\nsecond\n"
            with (
                patch.object(main, "SCRIPT_PATH", root / "workspace_script.py"),
                patch.object(main, "AUDIT_LEDGER_PATH", root / "audit.jsonl"),
                patch.object(main, "AUDIT_HEAD_PATH", root / "audit.head"),
                patch.object(main, "_request_spec_fix", return_value=candidate) as repair,
                patch.object(main, "_save_code") as save,
                patch.object(main, "_show_code") as show,
                patch.object(main, "_run_script") as run,
                patch.object(main.Prompt, "ask") as prompt,
                patch.object(main.CONSOLE, "print"),
            ):
                main._handle_generated_code(assistant, candidate)

            self.assertEqual(repair.call_count, main.MAX_SPEC_REPAIRS)
            self.assertIn("max_lines:1 — file has 2 lines (limit 1)", repair.call_args.args[2])
            save.assert_not_called()
            show.assert_not_called()
            run.assert_not_called()
            prompt.assert_not_called()


class GeneratedCandidateWarningTests(unittest.TestCase):
    def test_code_candidate_shows_advisory_file_warning(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            assistant = Mock()
            assistant.active_specs = []
            output = io.StringIO()
            console = main.Console(file=output, color_system=None)
            with (
                patch.object(main, "SCRIPT_PATH", root / "workspace_script.py"),
                patch.object(main, "AUDIT_LEDGER_PATH", root / "audit.jsonl"),
                patch.object(main, "AUDIT_HEAD_PATH", root / "audit.head"),
                patch.object(main, "CONSOLE", console),
            ):
                candidate = "# generated\n" * 251
                self.assertEqual(
                    main._ensure_spec_compliance(assistant, candidate),
                    candidate,
                )

            self.assertIn(
                "[Token Guard] file has 251 lines (limit 250)",
                output.getvalue(),
            )


if __name__ == "__main__":
    unittest.main()
