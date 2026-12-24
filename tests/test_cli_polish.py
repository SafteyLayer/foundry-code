import io
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import main
import start


class CliPresentationTests(unittest.TestCase):
    def test_guard_badge_includes_selected_profile(self):
        rendered = main.format_guard_badge("report.py")
        self.assertEqual(rendered.plain, "Foundry-Guard · profile: report.py")

    def test_live_ribbon_reports_invalid_audit_without_claiming_verification(self):
        rendered = main.format_live_ribbon("gemini:model-a", 4, False)
        self.assertEqual(
            rendered.plain,
            "model gemini:model-a  ·  policies 4  ·  audit INVALID  ·  cost $0.00",
        )
        self.assertNotIn("verified", rendered.plain.lower())

    def test_live_ribbon_uses_current_validated_sources(self):
        assistant = SimpleNamespace(provider="ollama", model="local")
        with (
            patch.object(main, "_load_tool_policies", return_value={"default": {}}),
            patch.object(main, "verify_audit_ledger", return_value={"valid": False}),
        ):
            rendered = main._live_status_ribbon(assistant)

        self.assertIn("ollama:local", rendered.plain)
        self.assertIn("policies 1", rendered.plain)
        self.assertIn("audit INVALID", rendered.plain)

    def test_usage_is_one_compact_dim_line(self):
        rendered = main.format_usage_line(12, 34, 56, 78)
        self.assertEqual(
            rendered.plain,
            "Tokens 12 in · 34 out  |  session 56 in / 78 out",
        )
        self.assertEqual(rendered.style, "dim")
        self.assertEqual(
            main.format_usage_line(None, None, 0, 0).plain,
            "Tokens n/a in · n/a out  |  session 0 in / 0 out",
        )

    def test_panels_use_rounded_borders_and_subtle_colors(self):
        panel = main.Panel("content", border_style="error")
        self.assertEqual(panel.box, main.box.ROUNDED)
        self.assertEqual(panel.padding, (0, 1))
        self.assertEqual(panel.border_style, "dim red")

    def test_guarded_run_displays_its_selected_profile(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            script = root / "tool.py"
            script.write_text("print('safe')\n", encoding="utf-8")
            output = io.StringIO()
            console = main.Console(file=output, color_system=None)
            result = subprocess.CompletedProcess([], 0, "", "")
            with (
                patch.object(main, "WORKSPACE_DIR", directory),
                patch.object(main, "AUDIT_LEDGER_PATH", root / "audit.jsonl"),
                patch.object(main, "AUDIT_HEAD_PATH", root / "audit.head"),
                patch.object(main, "CONSOLE", console),
                patch.object(main.subprocess, "run", return_value=result),
            ):
                main._run_guarded_script(
                    script, [], (), "tool_execution", "tool.py",
                    {"domains": [], "write_paths": [], "allow_subprocess": False},
                )

            self.assertIn("Foundry-Guard · profile: tool.py", output.getvalue())


class LauncherPresentationTests(unittest.TestCase):
    def test_launcher_menu_is_aligned_and_has_five_dim_subtitles(self):
        output = io.StringIO()
        console = start.Console(file=output, width=120, color_system=None)
        start.render_menu(console)
        rendered = output.getvalue()

        self.assertEqual(len(start.OPTIONS), 5)
        for key, (label, _command) in start.OPTIONS.items():
            self.assertIn(f"{key}.", rendered)
            self.assertIn(label, rendered)
            self.assertIn(start.OPTION_SUBTITLES[key], rendered)

    def test_launcher_countdown_renders_live_five_second_deadline(self):
        self.assertEqual(
            start.format_countdown(5).plain,
            "Choose 1–5 · Foundry-Code starts in 5s",
        )
        self.assertEqual(
            start.format_countdown(1).plain,
            "Choose 1–5 · Foundry-Code starts in 1s",
        )
        self.assertEqual(
            start.format_countdown(0).plain,
            "Starting Foundry-Code…",
        )
        self.assertEqual(start.SELECTION_TIMEOUT_SECONDS, 5)

    def test_launcher_keeps_number_selection_and_timeout_default(self):
        with (
            patch.object(start, "Live"),
            patch.object(start.CONSOLE, "print"),
            patch.object(start.select, "select", return_value=([1], [], [])),
            patch.object(start.sys, "stdin", io.StringIO("4\n")),
        ):
            self.assertEqual(start.choose_option(), "4")

        with (
            patch.object(start, "Live"),
            patch.object(start.CONSOLE, "print"),
            patch.object(start.select, "select", return_value=([], [], [])) as wait,
            patch.object(start.time, "monotonic", side_effect=[0, 0, 5]),
        ):
            self.assertEqual(start.choose_option(), "1")
        self.assertEqual(wait.call_args.args[3], 1.0)


class EntryPointTests(unittest.TestCase):
    def test_project_scripts_point_to_cli_and_offline_demo(self):
        project = tomllib.loads(
            Path("pyproject.toml").read_text(encoding="utf-8")
        )
        self.assertEqual(project["project"]["scripts"], {
            "foundry": "main:cli_main",
            "foundry-demo": "main:demo_main",
        })

    def test_console_entry_point_forwards_arguments(self):
        with (
            patch.object(main, "main", return_value=2) as app_main,
            patch.object(sys, "argv", ["foundry", "--demo"]),
        ):
            self.assertEqual(main.cli_main(), 2)
        app_main.assert_called_once_with(["--demo"])

    def test_demo_entry_point_calls_offline_demo(self):
        with patch.object(main, "run_governed_demo", return_value=0) as demo:
            self.assertEqual(main.demo_main(), 0)
        demo.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
