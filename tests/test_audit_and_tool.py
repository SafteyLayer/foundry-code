import hashlib
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import ANY, Mock, patch

import main
import start


class AuditAndToolTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        confirm = patch.object(main.Confirm, "ask", return_value=False)
        confirm.start()
        self.addCleanup(confirm.stop)
        self.workspace = Path(self.temporary.name) / "workspace"
        self.workspace.mkdir()
        self.ledger = self.workspace / "audit_ledger.jsonl"
        self.head = self.workspace / "audit_ledger.head"
        self.script = self.workspace / "workspace_script.py"
        for name, value in (
            ("WORKSPACE_DIR", str(self.workspace)),
            ("SCRIPT_PATH", self.script),
            ("AUDIT_LEDGER_PATH", self.ledger),
            ("AUDIT_HEAD_PATH", self.head),
        ):
            patcher = patch.object(main, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_tool_resolution_fallback_and_rejects_escape_or_protected_aliases(self):
        (self.workspace / "tool.py").write_text("print('ok')\n", encoding="utf-8")
        (self.workspace / "main.py").write_text("# cli\n", encoding="utf-8")
        (self.workspace / "guard_runner.py").write_text("# runner\n", encoding="utf-8")
        outside = Path(self.temporary.name) / "outside.py"
        outside.write_text("print('outside')\n", encoding="utf-8")
        (self.workspace / "outside-link.py").symlink_to(outside)
        (self.workspace / "main-alias.py").symlink_to(self.workspace / "main.py")
        (self.workspace / "runner-alias.py").symlink_to(
            self.workspace / "guard_runner.py"
        )

        self.assertEqual(main._resolve_tool_target("tool"), self.workspace / "tool.py")
        self.assertEqual(
            main._resolve_tool_target("tool.py"), self.workspace / "tool.py"
        )
        for target in (
            "../outside.py",
            str(outside),
            "outside-link.py",
            "main.py",
            "guard_runner.py",
            "main-alias.py",
            "runner-alias.py",
        ):
            with self.subTest(target=target):
                with self.assertRaises(main.AssistantError):
                    main._resolve_tool_target(target)

    def test_tool_forwards_arguments_domains_and_only_allowlisted_environment(self):
        secret = "output-secret-value"
        (self.workspace / "tool.py").write_text("pass\n", encoding="utf-8")
        (self.workspace / "policies.json").write_text(json.dumps({
            "tool.py": {
                "domains": ["docs.example"],
                "write_paths": [],
                "allow_subprocess": False,
            }
        }), encoding="utf-8")
        completed = subprocess.CompletedProcess(
            args=["python"], returncode=0,
            stdout=f"printed {secret}", stderr=f"error {secret}",
        )
        with (
            patch.dict(os.environ, {
                "PATH": "/safe/bin",
                "HOME": "/safe/home",
                "APP_SECRET": secret,
                "UNRELATED_SETTING": "not-forwarded",
                main.BASELINE_DOMAINS_ENV: "corp.example",
            }, clear=True),
            patch.object(main.subprocess, "run", return_value=completed) as run,
            patch.object(main.CONSOLE, "print") as console_print,
        ):
            main._handle_tool_command('tool "two words" https://docs.example/path')

        command = run.call_args.args[0]
        self.assertEqual(command[-3:], [
            str(self.workspace / "tool.py"), "two words",
            "https://docs.example/path",
        ])
        environment = run.call_args.kwargs["env"]
        self.assertEqual(environment["PATH"], "/safe/bin")
        self.assertEqual(environment["HOME"], "/safe/home")
        self.assertNotIn("APP_SECRET", environment)
        self.assertNotIn("UNRELATED_SETTING", environment)
        domains = environment[main.ALLOWED_DOMAINS_ENV].split(",")
        self.assertIn("docs.example", domains)
        self.assertEqual(domains, ["docs.example"])
        rendered = " ".join(
            str(args[0].renderable)
            if args and isinstance(args[0], main.Panel)
            else str(args[0]) if args else ""
            for args, _ in console_print.call_args_list
        )
        self.assertNotIn(secret, rendered)
        self.assertIn("[redacted]", rendered)
        self.assertEqual(main.verify_audit_ledger()["entries"][0]["event"],
                         "tool_execution")

    def test_policy_init_is_deny_by_default_and_never_overwrites(self):
        policies_path = self.workspace / "policies.json"
        with patch.object(main.CONSOLE, "print"):
            main._handle_policy_command("init")
        original = policies_path.read_bytes()
        self.assertEqual(
            json.loads(original),
            {
                "default": {
                    "domains": [],
                    "write_paths": [],
                    "allow_subprocess": False,
                }
            },
        )
        with self.assertRaisesRegex(main.AssistantError, "already exists"):
            main._handle_policy_command("init")
        self.assertEqual(policies_path.read_bytes(), original)

    def test_startup_bootstraps_least_privilege_passports_without_overwriting(self):
        policies_path = self.workspace / "policies.json"
        main._ensure_default_tool_policies()
        created_bytes = policies_path.read_bytes()
        self.assertEqual(json.loads(created_bytes), {
            "default": {
                "domains": [], "write_paths": [], "allow_subprocess": False,
            },
            "hl_funding.py": {
                "domains": ["api.hyperliquid.xyz"],
                "write_paths": ["hl_funding.db", "hl_funding.db-*"],
                "allow_subprocess": False,
            },
            "signal_watch.py": {
                "domains": [],
                "write_paths": ["hl_funding.db", "hl_funding.db-*"],
                "allow_subprocess": False,
            },
            "backtest_signals.py": {
                "domains": [],
                "write_paths": ["hl_funding.db", "hl_funding.db-*"],
                "allow_subprocess": False,
            },
            "run_pipeline.py": {
                "domains": ["api.hyperliquid.xyz"],
                "write_paths": ["hl_funding.db", "hl_funding.db-*"],
                "allow_subprocess": True,
            },
            "repo_auditor.py": {
                "domains": ["github.com", "githubusercontent.com"],
                "write_paths": ["*.json", "*.md"],
                "allow_subprocess": False,
            },
        })
        main._ensure_default_tool_policies()
        self.assertEqual(policies_path.read_bytes(), created_bytes)

        custom_bytes = b'{"default":{"domains":[],"write_paths":[],"allow_subprocess":false}}\n'
        policies_path.write_bytes(custom_bytes)
        main._ensure_default_tool_policies()
        self.assertEqual(policies_path.read_bytes(), custom_bytes)

    def test_startup_rejects_unsafe_existing_policy_file(self):
        policies_path = self.workspace / "policies.json"
        policies_path.mkdir()
        with self.assertRaisesRegex(main.AssistantError, "regular workspace file"):
            main._ensure_default_tool_policies()
        policies_path.rmdir()
        policies_path.write_text(
            '{"report.py":{"domains":"invalid","allow_subprocess":false}}',
            encoding="utf-8",
        )
        with self.assertRaisesRegex(main.AssistantError, "domains"):
            main._ensure_default_tool_policies()

    def test_main_bootstraps_policies_before_configuring_an_llm(self):
        assistant = Mock()
        assistant.ensure_configured.side_effect = main.AssistantError(
            "No provider configured."
        )
        with (
            patch.object(main, "CodingAssistant", return_value=assistant),
            patch.object(main.CONSOLE, "print"),
        ):
            self.assertEqual(main.main(), 2)
        self.assertEqual(
            json.loads((self.workspace / "policies.json").read_text()),
            main.DEFAULT_TOOL_POLICIES,
        )

    def test_launcher_routes_option_five_to_noninteractive_demo(self):
        self.assertEqual(start.OPTIONS["5"], (
            "Offline Foundry-Guard demo", ["main.py", "--demo"]
        ))
        with (
            patch.object(start, "choose_option", return_value="5"),
            patch.object(
                start.subprocess, "run",
                return_value=subprocess.CompletedProcess([], 0),
            ) as run,
            patch("builtins.print"),
        ):
            self.assertEqual(start.main(), 0)
        self.assertEqual(
            Path(run.call_args.args[0][-2]).name, "main.py"
        )
        self.assertEqual(run.call_args.args[0][-1], "--demo")
        self.assertEqual(run.call_args.kwargs["cwd"], start.PROJECT_ROOT)

    def test_offline_demo_runs_spec_policy_env_and_audit_checks(self):
        shutil.copyfile(
            Path(main.__file__).with_name("guard_runner.py"),
            self.workspace / "guard_runner.py",
        )
        output = io.StringIO()
        console = main.Console(
            file=output,
            width=120,
            color_system=None,
            theme=main.Theme({
                "info": "cyan", "success": "green", "warning": "yellow",
                "error": "bold red",
            }),
        )
        with (
            patch.object(main, "RUNNER_PATH", self.workspace / "guard_runner.py"),
            patch.object(main, "CONSOLE", console),
            patch.object(main, "CodingAssistant") as assistant_class,
        ):
            self.assertEqual(main.main(["--demo"]), 0)
        assistant_class.assert_not_called()

        rendered = output.getvalue()
        self.assertIn("SHA-256 receipt:", rendered)
        self.assertIn("Audit chain verified", rendered)
        self.assertIn("6 total record(s)", rendered)
        self.assertIn("Verified repaired script ran successfully", rendered)
        self.assertIn("Foundry-Code offline demo completed successfully", rendered)
        self.assertIn("Unauthorized domain was blocked", rendered)
        self.assertIn(".env read was blocked", rendered)

    def test_policy_list_show_and_default_fallback_are_readable(self):
        (self.workspace / "policies.json").write_text(
            json.dumps({
                "default": {
                    "domains": [],
                    "write_paths": [],
                    "allow_subprocess": False,
                },
                "report.py": {
                    "domains": ["api.example"],
                    "allow_subprocess": True,
                },
            }),
            encoding="utf-8",
        )
        output = io.StringIO()
        console = main.Console(file=output, width=120, color_system=None)
        with patch.object(main, "CONSOLE", console):
            main._handle_policy_command("")
            main._handle_policy_command("show report.py")
            main._handle_policy_command("show other.py")
        rendered = output.getvalue()
        self.assertIn("report.py", rendered)
        self.assertIn("api.example", rendered)
        self.assertIn("workspace writes", rendered)
        self.assertIn("Subprocesses: allowed", rendered)
        self.assertIn("default", rendered)
        self.assertIn("Passport for other.py: default", rendered)
        (self.workspace / "policies.json").unlink()
        with patch.object(main.CONSOLE, "print") as print_output:
            main._handle_policy_command("show other.py")
        self.assertIn(
            "existing /tool defaults apply",
            str(print_output.call_args.args[0]),
        )

    def test_malformed_policy_configuration_fails_explicitly(self):
        (self.workspace / "policies.json").write_text(
            '{"tool.py":{"domains":"not-a-list","allow_subprocess":false}}',
            encoding="utf-8",
        )
        with self.assertRaisesRegex(main.AssistantError, "domains"):
            main._load_tool_policies()

    def test_matching_passport_overrides_domains_and_is_audited(self):
        (self.workspace / "report.py").write_text("pass\n", encoding="utf-8")
        (self.workspace / "policies.json").write_text(
            json.dumps({
                "report.py": {
                    "domains": ["approved.example"],
                    "write_paths": ["reports/*.csv"],
                    "allow_subprocess": False,
                }
            }),
            encoding="utf-8",
        )
        completed = subprocess.CompletedProcess(
            args=["python"], returncode=0, stdout="", stderr=""
        )
        with (
            patch.dict(os.environ, {
                main.BASELINE_DOMAINS_ENV: "baseline.example",
            }, clear=True),
            patch.object(main.subprocess, "run", return_value=completed) as run,
            patch.object(main.CONSOLE, "print"),
        ):
            main._handle_tool_command(
                "report.py https://argument.example/data"
            )
        environment = run.call_args.kwargs["env"]
        self.assertEqual(
            environment[main.ALLOWED_DOMAINS_ENV], "approved.example"
        )
        self.assertEqual(environment[main.POLICY_PROFILE_ENV], "report.py")
        self.assertEqual(
            json.loads(environment[main.POLICY_WRITE_PATHS_ENV]),
            ["reports/*.csv"],
        )
        self.assertEqual(environment[main.POLICY_SUBPROCESS_ENV], "0")
        entries = main.verify_audit_ledger()["entries"]
        self.assertEqual(entries[0]["policy_profile"], "report.py")
        self.assertTrue(main.verify_audit_ledger()["valid"])

    def test_declined_passport_uses_deny_by_default_and_is_audited(self):
        (self.workspace / "report.py").write_text("pass\n", encoding="utf-8")
        completed = subprocess.CompletedProcess(
            args=["python"], returncode=0, stdout="", stderr=""
        )
        with (
            patch.dict(os.environ, {}, clear=True),
            patch.object(main.subprocess, "run", return_value=completed) as run,
            patch.object(main.CONSOLE, "print"),
        ):
            main._handle_tool_command("report.py https://argument.example/data")
        child_environment = run.call_args.kwargs["env"]
        self.assertEqual(child_environment[main.ALLOWED_DOMAINS_ENV], "")
        self.assertEqual(child_environment[main.POLICY_PROFILE_ENV], "default")
        self.assertEqual(
            json.loads(child_environment[main.POLICY_WRITE_PATHS_ENV]), []
        )
        self.assertEqual(
            main.verify_audit_ledger()["entries"][0]["policy_profile"], "default"
        )

        (self.workspace / "policies.json").write_text(
            json.dumps({
                "default": {
                    "domains": [],
                    "write_paths": [],
                    "allow_subprocess": False,
                }
            }),
            encoding="utf-8",
        )
        with (
            patch.object(main.subprocess, "run", return_value=completed) as run,
            patch.object(main.CONSOLE, "print"),
        ):
            main._handle_tool_command("report.py")
        self.assertEqual(
            run.call_args.kwargs["env"][main.ALLOWED_DOMAINS_ENV], ""
        )
        self.assertEqual(
            main.verify_audit_ledger()["entries"][-1]["policy_profile"], "default"
        )
        self.assertTrue(main.verify_audit_ledger()["valid"])

    def test_timeout_audit_keeps_selected_policy_profile(self):
        (self.workspace / "report.py").write_text("pass\n", encoding="utf-8")
        (self.workspace / "policies.json").write_text(
            json.dumps({
                "report.py": {
                    "domains": [],
                    "allow_subprocess": False,
                }
            }),
            encoding="utf-8",
        )
        timeout = subprocess.TimeoutExpired(
            cmd="guard_runner", timeout=main.SCRIPT_TIMEOUT_SECONDS
        )
        with (
            patch.object(main.subprocess, "run", side_effect=timeout),
            patch.object(main.CONSOLE, "print"),
        ):
            with self.assertRaises(main.AssistantError):
                main._handle_tool_command("report.py")
        entry = main.verify_audit_ledger()["entries"][0]
        self.assertEqual(entry["policy_profile"], "report.py")
        self.assertEqual(entry["exit_code"], 124)

    def test_audit_writer_uses_canonical_hashes_and_detects_changes(self):
        first = main._append_audit_entry(
            "code_candidate", "workspace_script.py", "a" * 64
        )
        second = main._append_audit_entry(
            "run_execution", "workspace_script.py", "b" * 64, 0
        )
        self.assertEqual(first["prev_hash"], main.AUDIT_GENESIS_HASH)
        payload = {key: value for key, value in first.items() if key != "entry_hash"}
        self.assertEqual(
            first["entry_hash"],
            hashlib.sha256(main._canonical_audit_json(payload).encode()).hexdigest(),
        )
        self.assertEqual(second["prev_hash"], first["entry_hash"])
        self.assertTrue(main.verify_audit_ledger()["valid"])

        records = self.ledger.read_text(encoding="utf-8").splitlines()
        altered = json.loads(records[0])
        altered["script"] = "changed.py"
        records[0] = json.dumps(altered)
        self.ledger.write_text("\n".join(records) + "\n", encoding="utf-8")
        verification = main.verify_audit_ledger()
        self.assertFalse(verification["valid"])
        self.assertEqual(verification["line"], 1)
        self.assertIn("hash", verification["error"])

    def test_audit_reports_malformed_lines_and_truncated_tail(self):
        self.ledger.write_text("{not json}\n", encoding="utf-8")
        verification = main.verify_audit_ledger()
        self.assertFalse(verification["valid"])
        self.assertEqual(verification["line"], 1)
        self.assertEqual(verification["error"], "malformed JSON")

        self.ledger.unlink()
        self.head.unlink(missing_ok=True)
        main._append_audit_entry("tool_execution", "one.py", "a" * 64, 0)
        main._append_audit_entry("tool_execution", "two.py", "b" * 64, 0)
        self.ledger.write_text(
            self.ledger.read_text(encoding="utf-8").splitlines()[0] + "\n",
            encoding="utf-8",
        )
        verification = main.verify_audit_ledger()
        self.assertFalse(verification["valid"])
        self.assertEqual(verification["line"], 2)
        self.assertIn("chain head", verification["error"])

    def test_candidate_spec_save_and_run_lifecycle_events_are_recorded(self):
        class InvalidCandidateAssistant:
            active_specs = ["def:required"]

        with (
            patch.object(main, "_request_spec_fix", return_value="print('still bad')"),
            patch.object(main.CONSOLE, "print"),
        ):
            self.assertIsNone(
                main._ensure_spec_compliance(
                    InvalidCandidateAssistant(), "print('initial')"
                )
            )

        self.script.write_bytes(b"new script bytes\n")
        target = self.workspace / "existing.py"
        target.write_bytes(b"old bytes\n")
        with (
            patch.object(main.Confirm, "ask", return_value=True),
            patch.object(main.CONSOLE, "print"),
        ):
            main._save_working_script("existing.py")
        self.assertEqual(target.read_bytes(), b"new script bytes\n")

        completed = subprocess.CompletedProcess(
            args=["python"], returncode=3, stdout="", stderr="failure"
        )
        with (
            patch.object(main.subprocess, "run", return_value=completed),
            patch.object(main.CONSOLE, "print"),
        ):
            result = main._run_script(("api.example",))
        self.assertEqual(result.returncode, 3)

        entries = main.verify_audit_ledger()["entries"]
        events = [entry["event"] for entry in entries]
        self.assertEqual(events.count("code_candidate"), main.MAX_SPEC_REPAIRS + 1)
        self.assertEqual(
            events.count("failed_spec_validation"), main.MAX_SPEC_REPAIRS + 1
        )
        self.assertIn("confirmed_save_overwrite", events)
        self.assertIn("run_execution", events)
        save_entry = next(
            entry for entry in entries
            if entry["event"] == "confirmed_save_overwrite"
        )
        self.assertEqual(save_entry["script_sha256"],
                         hashlib.sha256(b"new script bytes\n").hexdigest())

    def test_audit_and_tool_are_documented_and_routed_locally(self):
        with (
            patch.dict(os.environ, {"GEMINI_API_KEY": "gemini-test-key"}, clear=True),
            patch.object(main.Prompt, "ask", side_effect=[
                "/plan build a report", "/tool sample.py one", "/policy list", "/audit",
                "/diff sample.py", "/undo sample.py", "/help", "/exit"
            ]),
            patch.object(main, "_handle_plan_command") as handle_plan,
            patch.object(main, "_handle_tool_command") as handle_tool,
            patch.object(main, "_handle_policy_command") as handle_policy,
            patch.object(main, "_handle_diff_command") as handle_diff,
            patch.object(main, "_handle_undo_command") as handle_undo,
            patch.object(main.CodingAssistant, "respond") as respond,
            patch.object(main.CONSOLE, "print") as console_print,
        ):
            self.assertEqual(main.main(), 0)
        handle_plan.assert_called_once_with(
            ANY, "build a report"
        )
        handle_tool.assert_called_once_with("sample.py one")
        handle_policy.assert_called_once_with("list")
        handle_diff.assert_called_once()
        handle_undo.assert_called_once()
        self.assertEqual(handle_diff.call_args.args[1], "sample.py")
        self.assertEqual(handle_undo.call_args.args[1], "sample.py")
        respond.assert_not_called()
        rendered = "\n".join(
            str(args[0].renderable)
            if args and isinstance(args[0], main.Panel)
            else str(args[0]) if args else ""
            for args, _ in console_print.call_args_list
        )
        self.assertIn("/tool <filename.py>", rendered)
        self.assertIn("/plan <goal>", rendered)
        self.assertIn("bounded 2–4 step plan", rendered)
        self.assertIn("/audit", rendered)
        self.assertIn("/policy", rendered)
        self.assertIn("/diff [filename]", rendered)
        self.assertIn("/undo [filename]", rendered)
        self.assertIn("Core Coding", rendered)
        self.assertIn("Governance & Security", rendered)
        self.assertIn("Data & Session", rendered)
        self.assertIn("/clear", rendered)
        self.assertIn("/model provider:model-id", rendered)
        self.assertIn("Ask naturally, or use /code <prompt>", rendered)
        self.assertIn("Review the diff, then choose Run or Save.", rendered)
        self.assertNotIn("Commands:", rendered)
        self.assertIn("CHAIN VERIFIED", rendered)

    def test_audit_displays_only_ten_recent_entries_after_full_verification(self):
        for index in range(12):
            main._append_audit_entry(
                "tool_execution", f"script-{index}.py", f"{index:064x}", index
            )
        output = io.StringIO()
        console = main.Console(file=output, width=160, color_system=None)
        with patch.object(main, "CONSOLE", console):
            main._handle_audit_command()

        rendered = output.getvalue()
        self.assertIn("CHAIN VERIFIED", rendered)
        self.assertIn("script-2.py", rendered)
        self.assertIn("script-11.py", rendered)
        self.assertNotIn("script-1.py", rendered)


if __name__ == "__main__":
    unittest.main()
