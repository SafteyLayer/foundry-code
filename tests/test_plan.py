import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import main


class BoundedPlanTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.script = self.root / "workspace_script.py"
        self.script.write_text("print('base')\n", encoding="utf-8")
        self.assistant = main.CodingAssistant()
        self.assistant.loaded_script_target = "loaded.py"
        self.assistant.loaded_script_snapshot = "print('older')\n"
        self.ledger = self.root / "audit_ledger.jsonl"
        self.head = self.root / "audit_ledger.head"
        for name, value in (
            ("SCRIPT_PATH", self.script),
            ("WORKSPACE_DIR", str(self.root)),
            ("AUDIT_LEDGER_PATH", self.ledger),
            ("AUDIT_HEAD_PATH", self.head),
        ):
            patcher = patch.object(main, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    @staticmethod
    def completion(text):
        return main.Completion(text, "gemini", "free-model", None, None)

    @staticmethod
    def console(file):
        return main.Console(
            file=file,
            theme=main.Theme({
                "info": "cyan",
                "success": "green",
                "warning": "yellow",
                "error": "bold red",
            }),
        )

    def test_plan_json_requires_two_to_four_usable_steps(self):
        self.assertEqual(
            main._parse_plan_steps('["First step", "Second step"]'),
            ["First step", "Second step"],
        )
        self.assertEqual(
            len(main._parse_plan_steps(
                '["one", "two", "three", "four"]'
            )),
            4,
        )
        for response in (
            "not json",
            '["only one"]',
            '["one", "two", "three", "four", "five"]',
            '["one", 2]',
            '["one", " "]',
            '```json\n["one", "two"]\n```',
        ):
            with self.subTest(response=response):
                with self.assertRaises(main.AssistantError):
                    main._parse_plan_steps(response)

    def test_plan_builds_sequentially_and_preserves_pre_plan_diff_baseline(self):
        outputs = [
            self.completion('["Add a first output", "Add a second output"]'),
            self.completion("```python\nprint('base')\nprint('one')\n```"),
            self.completion(
                "```python\nprint('base')\nprint('one')\nprint('two')\n```"
            ),
        ]
        self.assistant.respond = Mock(side_effect=outputs)
        output = io.StringIO()
        console = self.console(output)
        with (
            patch.object(main, "CONSOLE", console),
            patch.object(main.Prompt, "ask", return_value="c"),
            patch.object(main, "_run_script") as run_script,
        ):
            main._handle_plan_command(self.assistant, "make two outputs")
            main._handle_diff_command(self.assistant)
        run_script.assert_not_called()

        prompts = [
            call.args[0]
            for call in self.assistant.respond.call_args_list
        ]
        self.assertIn("Current working script:\n```python\nprint('base')", prompts[1])
        self.assertIn("print('one')", prompts[2])
        self.assertIn("print('two')", self.script.read_text(encoding="utf-8"))
        self.assertIn("--- loaded.py", output.getvalue())
        self.assertNotIn("-print('older')", output.getvalue())
        self.assertNotIn("-print('older')", output.getvalue())
        self.assertIn("completed 2/2 steps", output.getvalue())
        self.assertIn("+2 / -0 lines", output.getvalue())
        self.assertEqual(self.assistant.plan_baseline_snapshot, "print('base')\n")
        verification = main.verify_audit_ledger()
        self.assertTrue(verification["valid"])
        self.assertEqual(
            [entry["event"] for entry in verification["entries"]],
            ["code_candidate", "code_candidate"],
        )

    def test_final_deterministic_spec_failure_repairs_and_audits_candidates(self):
        self.assistant.active_specs = ["def:required"]
        self.assistant.respond = Mock(side_effect=[
            self.completion('["First", "Define the required function"]'),
            self.completion("```python\nprint('first')\n```"),
            self.completion("```python\nprint('missing')\n```"),
            self.completion("```python\ndef required():\n    pass\n```"),
        ])
        with (
            patch.object(main, "CONSOLE", self.console(io.StringIO())),
            patch.object(main.Prompt, "ask", return_value="c"),
        ):
            main._handle_plan_command(self.assistant, "define required")

        self.assertIn("def required", self.script.read_text(encoding="utf-8"))
        entries = main.verify_audit_ledger()["entries"]
        self.assertTrue(main.verify_audit_ledger()["valid"])
        self.assertEqual(
            [entry["event"] for entry in entries],
            [
                "code_candidate",
                "code_candidate",
                "failed_spec_validation",
                "code_candidate",
            ],
        )
        repair_prompt = self.assistant.respond.call_args.args[0]
        self.assertIn("Validation failures:", repair_prompt)

    def test_intermediate_syntax_repairs_stop_after_existing_cap(self):
        invalid = "```python\nif True print('broken')\n```"
        self.assistant.respond = Mock(side_effect=[
            self.completion('["First", "Second"]'),
            self.completion(invalid),
            self.completion(invalid),
            self.completion(invalid),
            self.completion(invalid),
        ])
        with (
            patch.object(main, "CONSOLE", self.console(io.StringIO())),
            patch.object(main.Prompt, "ask") as prompt,
        ):
            main._handle_plan_command(self.assistant, "build it")

        prompt.assert_not_called()
        self.assertEqual(self.script.read_text(encoding="utf-8"), "print('base')\n")
        events = [
            entry["event"] for entry in main.verify_audit_ledger()["entries"]
        ]
        self.assertEqual(events.count("code_candidate"), 4)
        self.assertEqual(events.count("failed_spec_validation"), 4)
        self.assertTrue(main.verify_audit_ledger()["valid"])
        self.assertEqual(self.assistant.respond.call_count, 5)

    def test_plan_warns_for_each_generated_candidate(self):
        oversized = "# plan candidate\n" * 251
        self.assistant.respond = Mock(side_effect=[
            self.completion('["First", "Second"]'),
            self.completion(f"```python\n{oversized}```"),
            self.completion(f"```python\n{oversized}```"),
        ])
        output = io.StringIO()
        with (
            patch.object(main, "CONSOLE", self.console(output)),
            patch.object(main.Prompt, "ask", return_value="c"),
        ):
            main._handle_plan_command(self.assistant, "build an oversized sample")

        self.assertEqual(output.getvalue().count("[Token Guard]"), 2)

    def test_malformed_decomposition_never_starts_code_generation(self):
        self.assistant.respond = Mock(
            return_value=self.completion('["one"]')
        )
        with patch.object(main, "CONSOLE", self.console(io.StringIO())):
            with self.assertRaises(main.AssistantError):
                main._handle_plan_command(self.assistant, "build it")
        self.assertEqual(self.assistant.respond.call_count, 1)
        self.assertEqual(self.script.read_text(encoding="utf-8"), "print('base')\n")
        self.assertFalse(self.ledger.exists())


if __name__ == "__main__":
    unittest.main()
