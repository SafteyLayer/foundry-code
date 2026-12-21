import hashlib
import io
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import main


class AuditAndToolTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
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
        self.assertIn("api.coingecko.com", domains)
        self.assertIn("corp.example", domains)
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
                "/tool sample.py one", "/audit", "/help", "/exit"
            ]),
            patch.object(main, "_handle_tool_command") as handle_tool,
            patch.object(main.CodingAssistant, "respond") as respond,
            patch.object(main.CONSOLE, "print") as console_print,
        ):
            self.assertEqual(main.main(), 0)
        handle_tool.assert_called_once_with("sample.py one")
        respond.assert_not_called()
        rendered = "\n".join(
            str(args[0].renderable)
            if args and isinstance(args[0], main.Panel)
            else str(args[0]) if args else ""
            for args, _ in console_print.call_args_list
        )
        self.assertIn("/tool <filename.py>", rendered)
        self.assertIn("/audit", rendered)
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
