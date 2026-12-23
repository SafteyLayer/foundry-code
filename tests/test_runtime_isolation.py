import io
import json
import os
import sqlite3
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, call, patch

import main


class RuntimeIsolationTests(unittest.TestCase):
    def setUp(self):
        self.audit_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.audit_directory.cleanup)
        self.audit_patches = (
            patch.object(
                main, "AUDIT_LEDGER_PATH",
                Path(self.audit_directory.name) / "audit_ledger.jsonl",
            ),
            patch.object(
                main, "AUDIT_HEAD_PATH",
                Path(self.audit_directory.name) / "audit_ledger.head",
            ),
        )
        for audit_patch in self.audit_patches:
            audit_patch.start()
            self.addCleanup(audit_patch.stop)
        confirm = patch.object(main.Confirm, "ask", return_value=False)
        confirm.start()
        self.addCleanup(confirm.stop)

    def test_diff_renders_unified_changes_and_line_counts(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            script = root / "workspace_script.py"
            script.write_text("first\nchanged\n", encoding="utf-8")
            assistant = main.CodingAssistant()
            assistant.loaded_script_target = "loaded.py"
            assistant.loaded_script_snapshot = "first\nremoved\n"
            output = io.StringIO()
            console = main.Console(file=output, width=100, color_system=None)
            with (
                patch.object(main, "WORKSPACE_DIR", directory),
                patch.object(main, "SCRIPT_PATH", script),
                patch.object(main, "CONSOLE", console),
            ):
                main._handle_diff_command(assistant)
                (root / "other.py").write_text("extra\n", encoding="utf-8")
                main._handle_diff_command(assistant, "other.py")

            rendered = output.getvalue()
            self.assertIn("--- loaded.py", rendered)
            self.assertIn("+++ workspace_script.py", rendered)
            self.assertIn("@@", rendered)
            self.assertIn("-removed", rendered)
            self.assertIn("+changed", rendered)
            self.assertIn("Added 1 lines · removed 1 lines", rendered)
            self.assertIn("--- other.py", rendered)

    def test_code_edit_shows_compact_diff_for_loaded_script(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            script = root / "workspace_script.py"
            script.write_text("old\n", encoding="utf-8")
            assistant = main.CodingAssistant()
            assistant.loaded_script_target = "project.py"
            assistant.loaded_script_snapshot = "old\n"
            output = io.StringIO()
            console = main.Console(file=output, width=100, color_system=None)
            with (
                patch.object(main, "SCRIPT_PATH", script),
                patch.object(main, "CONSOLE", console),
                patch.object(main, "_ensure_spec_compliance", return_value="new\n"),
                patch.object(main, "_show_code"),
                patch.object(main.Prompt, "ask", return_value="c"),
            ):
                main._handle_generated_code(assistant, "new\n")

            self.assertEqual(script.read_text(encoding="utf-8"), "new\n")
            self.assertEqual(assistant.previous_working_script_snapshot, "old\n")
            self.assertIn("Changes: +1 lines · −1 lines", output.getvalue())

    def test_undo_restores_backup_hydrates_active_script_and_audits(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "project.py"
            backup = Path(f"{target}.bak")
            backup.write_bytes(b"restored\n")
            target.write_bytes(b"current\n")
            explicit_target = root / "another.py"
            explicit_target.write_bytes(b"current explicit\n")
            Path(f"{explicit_target}.bak").write_bytes(b"restored explicit\n")
            script = root / "workspace_script.py"
            script.write_bytes(b"working\n")
            output = io.StringIO()
            console = main.Console(file=output, width=100, color_system=None)
            with (
                patch.object(main, "WORKSPACE_DIR", directory),
                patch.object(main, "SCRIPT_PATH", script),
                patch.object(main, "AUDIT_LEDGER_PATH", root / "audit_ledger.jsonl"),
                patch.object(main, "AUDIT_HEAD_PATH", root / "audit_ledger.head"),
                patch.object(main, "CONSOLE", console),
            ):
                assistant = main.CodingAssistant()
                assistant.latest_script_target = "project.py"
                assistant.loaded_script_target = "project.py"
                assistant.loaded_script_snapshot = "current\n"
                main._handle_undo_command(assistant)
                main._handle_undo_command(assistant, "another")

                self.assertEqual(target.read_bytes(), b"restored\n")
                self.assertEqual(
                    explicit_target.read_bytes(), b"restored explicit\n"
                )
                self.assertEqual(script.read_bytes(), b"restored\n")
                self.assertEqual(assistant.loaded_script_snapshot, "restored\n")
                verification = main.verify_audit_ledger()

            self.assertTrue(verification["valid"])
            self.assertEqual(
                [entry["event"] for entry in verification["entries"]],
                ["rollback_restore", "rollback_restore"],
            )
            self.assertEqual(verification["entries"][0]["script"], "project.py")
            self.assertEqual(
                verification["entries"][0]["script_sha256"],
                main.hashlib.sha256(b"restored\n").hexdigest(),
            )
            self.assertEqual(
                verification["entries"][1]["script"], "another.py"
            )
            self.assertIn("9 bytes", output.getvalue())
            self.assertIn("18 bytes", output.getvalue())

    def test_undo_rejects_unsafe_protected_and_symlink_targets(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "safe.py"
            target.write_text("current\n", encoding="utf-8")
            Path(f"{target}.bak").write_text("old\n", encoding="utf-8")
            for name in main.PROTECTED_ROLLBACK_TARGETS:
                protected = root / name
                protected.write_text("# protected\n", encoding="utf-8")
                Path(f"{protected}.bak").write_text("# backup\n", encoding="utf-8")
            outside = root.parent / f"{root.name}-outside.py"
            outside.write_text("outside\n", encoding="utf-8")
            (root / "outside.py").symlink_to(outside)
            backup_link_target = root / "linked.py"
            backup_link_target.write_text("current\n", encoding="utf-8")
            Path(f"{backup_link_target}.bak").symlink_to(outside)
            script = root / "workspace_script.py"
            with (
                patch.object(main, "WORKSPACE_DIR", directory),
                patch.object(main, "SCRIPT_PATH", script),
                patch.object(main.CONSOLE, "print"),
            ):
                assistant = main.CodingAssistant()
                for name in (
                    "../safe.py",
                    "main",
                    "guard_runner.py",
                    "policies.json",
                    "audit_ledger.jsonl",
                    "outside.py",
                    "linked.py",
                ):
                    with self.subTest(name=name):
                        with self.assertRaises(main.AssistantError):
                            main._handle_undo_command(assistant, name)
            self.assertEqual(target.read_text(encoding="utf-8"), "current\n")

    def test_undo_does_not_restore_when_audit_ledger_is_invalid(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "project.py"
            target.write_text("current\n", encoding="utf-8")
            Path(f"{target}.bak").write_text("old\n", encoding="utf-8")
            ledger = root / "audit_ledger.jsonl"
            ledger.write_text("{invalid}\n", encoding="utf-8")
            assistant = main.CodingAssistant()
            with (
                patch.object(main, "WORKSPACE_DIR", directory),
                patch.object(main, "AUDIT_LEDGER_PATH", ledger),
                patch.object(main, "AUDIT_HEAD_PATH", root / "audit_ledger.head"),
            ):
                with self.assertRaisesRegex(main.AssistantError, "ledger is invalid"):
                    main._handle_undo_command(assistant, "project")

            self.assertEqual(target.read_text(encoding="utf-8"), "current\n")

    def test_load_rejects_traversal_and_targets_outside_workspace(self):
        with tempfile.TemporaryDirectory() as temporary_root:
            root = Path(temporary_root)
            workspace = root / "workspace"
            workspace.mkdir()
            outside = root / "outside.py"
            outside.write_text("print('outside')\n", encoding="utf-8")
            (workspace / "linked.py").symlink_to(outside)
            with patch.object(main, "WORKSPACE_DIR", str(workspace)):
                for filename in ("../outside.py", str(outside)):
                    with self.subTest(filename=filename):
                        with self.assertRaises(main.AssistantError):
                            main._resolve_load_target(filename)
                with self.assertRaises(main.AssistantError):
                    main._resolve_load_target("linked.py")

    def test_load_prefers_exact_file_then_falls_back_to_python_suffix(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            exact = root / "script.py"
            exact.write_text("print('exact')\n", encoding="utf-8")
            (root / "script.py.py").write_text("print('fallback')\n", encoding="utf-8")
            fallback = root / "other.py"
            fallback.write_text("print('loaded')\n", encoding="utf-8")
            with patch.object(main, "WORKSPACE_DIR", directory):
                self.assertEqual(main._resolve_load_target("script.py"), exact)
                self.assertEqual(main._resolve_load_target("other"), fallback)

    def test_load_hydrates_script_and_next_code_request_context(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = "print('loaded source')\n"
            (root / "existing.py").write_text(source, encoding="utf-8")
            active_script = root / "workspace_script.py"
            with (
                patch.object(main, "WORKSPACE_DIR", directory),
                patch.object(main, "SCRIPT_PATH", active_script),
                patch.dict(os.environ, {"GEMINI_API_KEY": "gemini-test-key"}, clear=True),
                patch.object(main.CONSOLE, "print") as console_print,
            ):
                assistant = main.CodingAssistant()
                main._load_script(assistant, "existing")
                completion = main.Completion(
                    "```python\nprint('updated')\n```", "gemini", "model", None, None
                )
                with patch.object(assistant, "complete", return_value=completion):
                    assistant.respond("Add a message", is_code=True)

            self.assertEqual(active_script.read_text(encoding="utf-8"), source)
            self.assertIn("existing.py", assistant.messages[0]["content"])
            self.assertIn(source, assistant.messages[0]["content"])
            self.assertIsNone(assistant.loaded_script_context)
            panels = [
                args[0] for args, _ in console_print.call_args_list
                if args and isinstance(args[0], main.Panel)
            ]
            self.assertTrue(any(
                "existing.py" in str(panel.renderable)
                and "1 lines" in str(panel.renderable)
                and f"{len(source.encode()):,} bytes" in str(panel.renderable)
                for panel in panels
            ))

    def test_load_rejects_oversized_file_without_changing_active_script(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "large.py").write_text("x" * (main.MAX_LOAD_CHARS + 1), encoding="utf-8")
            active_script = root / "workspace_script.py"
            active_script.write_text("keep this\n", encoding="utf-8")
            with (
                patch.object(main, "WORKSPACE_DIR", directory),
                patch.object(main, "SCRIPT_PATH", active_script),
            ):
                assistant = main.CodingAssistant()
                with self.assertRaisesRegex(main.AssistantError, "25,000-character"):
                    main._load_script(assistant, "large.py")

            self.assertEqual(active_script.read_text(encoding="utf-8"), "keep this\n")
            self.assertIsNone(assistant.loaded_script_context)

    def test_confirmed_save_overwrite_backs_up_previous_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            active_script = root / "workspace_script.py"
            active_script.write_bytes(b"new bytes\n")
            target = root / "project.py"
            target.write_bytes(b"\xffold bytes\r\n")
            with (
                patch.object(main, "WORKSPACE_DIR", directory),
                patch.object(main, "SCRIPT_PATH", active_script),
                patch.object(main.Confirm, "ask", return_value=True),
                patch.object(main.CONSOLE, "print") as console_print,
            ):
                assistant = main.CodingAssistant()
                main._save_working_script("project", assistant)

            self.assertEqual(target.read_bytes(), b"new bytes\n")
            self.assertEqual(Path(f"{target}.bak").read_bytes(), b"\xffold bytes\r\n")
            self.assertEqual(assistant.latest_script_target, "project.py")
            self.assertIn(
                "project.py.bak",
                str(console_print.call_args.args[0].renderable),
            )

    def test_declined_save_overwrite_leaves_target_and_backup_unchanged(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            active_script = root / "workspace_script.py"
            active_script.write_bytes(b"new bytes\n")
            target = root / "project.py"
            target.write_bytes(b"old bytes\n")
            backup = Path(f"{target}.bak")
            backup.write_bytes(b"existing backup\n")
            with (
                patch.object(main, "WORKSPACE_DIR", directory),
                patch.object(main, "SCRIPT_PATH", active_script),
                patch.object(main.Confirm, "ask", return_value=False),
                patch.object(main.CONSOLE, "print"),
            ):
                main._save_working_script("project")

            self.assertEqual(target.read_bytes(), b"old bytes\n")
            self.assertEqual(backup.read_bytes(), b"existing backup\n")

    def test_script_receives_only_approved_values_and_guard_domains(self):
        parent_environment = {
            "PATH": "/usr/bin",
            "PYTHONPATH": "/workspace/lib",
            "LANG": "en_US.UTF-8",
            "LC_ALL": "C.UTF-8",
            "HOME": "/home/test",
            "GEMINI_API_KEY": "secret-key-value",
            "GROQ_API_KEY": "groq-key-value",
            "OPENROUTER_API_KEY": "router-key-value",
            "OPENAI_API_KEY": "openai-key-value",
            "UNRELATED_SETTING": "must-not-pass",
        }
        completed = subprocess.CompletedProcess(
            args=["python"], returncode=0, stdout="", stderr=""
        )
        with (
            patch.dict(os.environ, parent_environment, clear=True),
            patch.object(main.subprocess, "run", return_value=completed) as run,
            patch.object(main.CONSOLE, "print") as console_print,
        ):
            result = main._run_script()

        self.assertIs(result, completed)
        self.assertEqual(
            run.call_args.kwargs["env"],
            {
                "PATH": "/usr/bin",
                "PYTHONPATH": "/workspace/lib",
                "LANG": "en_US.UTF-8",
                "LC_ALL": "C.UTF-8",
                "HOME": "/home/test",
                "ALLOWED_DOMAINS": ",".join(
                    main.configured_allowed_domains("")
                ),
            },
        )
        self.assertIn("guard_runner.py", run.call_args.args[0][1])
        notice = " ".join(str(call) for call in console_print.call_args_list)
        self.assertIn("PYTHONPATH", notice)
        self.assertIn("redacted", notice)
        self.assertIn("secret isolation", notice)

    def test_redactor_masks_secrets_api_key_shapes_and_workspace_path(self):
        secret = "test-secret-value-123"
        session_token = "session-token-value-456"
        google_key = "AIza" + "A" * 32
        openai_key = "sk-proj-" + "B" * 24
        groq_key = "gsk_" + "C" * 24
        workspace_path = str(Path(main.__file__).resolve().parent)
        with patch.dict(
            os.environ,
            {
                "SERVICE_SECRET": secret,
                "SESSION_TOKEN": session_token,
                "SHORT_PASSWORD": "tiny",
            },
            clear=True,
        ):
            text = main.redact_sensitive_output(
                f"{secret} {session_token} tiny {google_key} {openai_key} "
                f"{groq_key} {workspace_path}/workspace_script.py"
            )

        self.assertNotIn(secret, text)
        self.assertNotIn(session_token, text)
        self.assertIn("tiny", text)
        self.assertNotIn(google_key, text)
        self.assertNotIn(openai_key, text)
        self.assertNotIn(groq_key, text)
        self.assertNotIn(workspace_path, text)
        self.assertGreaterEqual(text.count("[redacted]"), 4)
        self.assertIn("[workspace]/workspace_script.py", text)

    def test_repair_request_redacts_traceback_before_sending_it(self):
        secret = "active-secret-value-123"
        assistant = Mock()
        assistant.respond.return_value = main.Completion(
            "```python\nprint('fixed')\n```", "gemini", "model", None, None
        )
        with patch.dict(os.environ, {"MY_API_SECRET": secret}, clear=True):
            main._request_error_fix(assistant, "print('run')", f"Error: {secret}")

        request = assistant.respond.call_args.args[0]
        self.assertNotIn(secret, request)
        self.assertIn("[redacted]", request)

    def test_timeout_output_is_redacted(self):
        secret = "timeout-secret-value"
        timeout = subprocess.TimeoutExpired(
            cmd="script", timeout=main.SCRIPT_TIMEOUT_SECONDS,
            output=f"stdout {secret}".encode(),
            stderr=f"stderr {secret}".encode(),
        )
        with (
            patch.dict(os.environ, {"APP_SECRET": secret}, clear=True),
            patch.object(main.subprocess, "run", side_effect=timeout),
            patch.object(main.CONSOLE, "print"),
        ):
            with self.assertRaises(main.AssistantError) as raised:
                main._run_script()

        self.assertNotIn(secret, str(raised.exception))
        self.assertEqual(str(raised.exception).count("[redacted]"), 2)

    def test_traceback_repairs_stop_at_three_and_each_run_is_explicit(self):
        failures = [
            subprocess.CompletedProcess(
                args=["python"], returncode=1, stdout="", stderr=f"failure {n}"
            )
            for n in range(4)
        ]
        prompt = ["r", "r", "r", "r", "c"]
        assistant = Mock()
        with (
            patch.object(main.Prompt, "ask", side_effect=prompt),
            patch.object(main, "_run_script", side_effect=failures) as run,
            patch.object(
                main, "_request_error_fix",
                side_effect=[
                    "print('patched one')",
                    "print('patched two')",
                    "print('patched three')",
                ],
            ) as repair,
            patch.object(main, "_save_code") as save,
            patch.object(main, "_show_code"),
            patch.object(main.CONSOLE, "print") as console_print,
        ):
            main._handle_generated_code(assistant, "original")

        self.assertEqual(run.call_count, 4)
        self.assertEqual(repair.call_count, main.MAX_TRACEBACK_REPAIRS)
        self.assertEqual(save.call_args_list[-3:], [
            call("print('patched one')"),
            call("print('patched two')"),
            call("print('patched three')"),
        ])
        self.assertTrue(any(
            "limit reached" in str(args[0]).lower()
            for args, _ in console_print.call_args_list
        ))

    def test_manual_fix_still_requires_a_separate_run_choice(self):
        result = subprocess.CompletedProcess(
            args=["python"], returncode=1, stdout="", stderr="traceback"
        )
        with (
            patch.object(
                main.Prompt, "ask", side_effect=["r", "c"]
            ) as prompt_ask,
            patch.object(main, "_run_script", return_value=result) as run,
            patch.object(main, "_request_error_fix", return_value="patched") as repair,
            patch.object(main, "_save_code"),
            patch.object(main, "_show_code"),
            patch.object(main.CONSOLE, "print"),
        ):
            main._handle_generated_code(Mock(), "original")

        run.assert_called_once_with(
            (), "default",
            {"domains": [], "write_paths": [], "allow_subprocess": False},
        )
        repair.assert_called_once()
        self.assertIn(
            "secrets isolated; output redacted",
            prompt_ask.call_args_list[0].args[0].lower(),
        )

    def test_script_output_is_redacted_before_console_display(self):
        secret = "visible-output-secret-123"
        failure = subprocess.CompletedProcess(
            args=["python"],
            returncode=1,
            stdout=f"printed {secret}",
            stderr=f"traceback {secret}",
        )
        with (
            patch.dict(os.environ, {"APP_SECRET": secret}, clear=True),
            patch.object(main.Prompt, "ask", side_effect=["r", "c"]),
            patch.object(main, "_run_script", return_value=failure),
            patch.object(main, "_request_error_fix", return_value="patched"),
            patch.object(main, "_save_code"),
            patch.object(main, "_show_code"),
            patch.object(main.CONSOLE, "print") as console_print,
        ):
            main._handle_generated_code(Mock(), "original")

        panels = [
            args[0].renderable
            for args, _ in console_print.call_args_list
            if args and isinstance(args[0], main.Panel)
        ]
        self.assertTrue(any("printed [redacted]" in panel for panel in panels))
        self.assertTrue(any("traceback [redacted]" in panel for panel in panels))
        self.assertTrue(all(secret not in panel for panel in panels))

    def test_cap_is_reported_when_third_repair_request_fails(self):
        failure = subprocess.CompletedProcess(
            args=["python"], returncode=1, stdout="", stderr="traceback"
        )
        with (
            patch.object(main.Prompt, "ask", side_effect=["r", "r", "r"]),
            patch.object(main, "_run_script", return_value=failure),
            patch.object(
                main, "_request_error_fix",
                side_effect=[
                    "print('patched one')",
                    "print('patched two')",
                    main.AssistantError("offline"),
                ],
            ),
            patch.object(main, "_save_code"),
            patch.object(main, "_show_code"),
            patch.object(main.CONSOLE, "print") as console_print,
        ):
            main._handle_generated_code(Mock(), "original")

        self.assertTrue(any(
            "limit reached" in str(args[0]).lower()
            for args, _ in console_print.call_args_list
        ))

    def test_policy_block_skips_automatic_traceback_repair(self):
        blocked = subprocess.CompletedProcess(
            args=["python"],
            returncode=77,
            stdout="",
            stderr="BLOCKED_NETWORK_EGRESS: blocked.example",
        )
        assistant = Mock()
        assistant.current_allowed_domains = ("api.coingecko.com",)
        with (
            patch.object(main.Prompt, "ask", return_value="r") as prompt_ask,
            patch.object(main, "_run_script", return_value=blocked) as run,
            patch.object(main, "_request_error_fix") as repair,
            patch.object(main, "_save_code"),
            patch.object(main, "_show_code"),
            patch.object(main.CONSOLE, "print") as console_print,
        ):
            main._handle_generated_code(assistant, "original")

        run.assert_called_once_with(
            (), "default",
            {"domains": [], "write_paths": [], "allow_subprocess": False},
        )
        repair.assert_not_called()
        self.assertIn("review the proposed passport", prompt_ask.call_args.args[0])
        self.assertTrue(any(
            isinstance(args[0], main.Panel)
            and args[0].title == "Foundry-Guard policy block"
            for args, _ in console_print.call_args_list
        ))

    def test_provider_fallback_stays_on_configured_free_models(self):
        environment = {
            "GEMINI_API_KEY": "gemini-test-key",
            "OPENROUTER_API_KEY": "openrouter-test-key",
        }
        completion = main.Completion(
            "answer", "openrouter",
            "qwen/qwen-2.5-coder-32b-instruct:free", 1, 1,
        )
        with (
            patch.dict(os.environ, environment, clear=True),
            patch.object(main.CONSOLE, "print"),
        ):
            assistant = main.CodingAssistant()
            with patch.object(
                assistant, "_request",
                side_effect=[main.AssistantError("unavailable"), completion],
            ) as request:
                answer = assistant.complete(is_code=True)

        self.assertIs(answer, completion)
        self.assertEqual(
            request.call_args_list,
            [
                call("gemini", "gemini-3.5-flash-lite"),
                call("openrouter", "qwen/qwen3-coder:free"),
            ],
        )
        self.assertTrue(assistant._last_request_is_code)

    def test_code_forcing_and_classification_are_unchanged(self):
        self.assertEqual(
            main.classify_request("/code build a python script"),
            (True, "build a python script"),
        )
        self.assertEqual(
            main.classify_request("What is Python?"),
            (False, "What is Python?"),
        )
        self.assertEqual(
            main.PROVIDER_ORDER,
            ("gemini", "groq", "openrouter", "openai", "ollama"),
        )
        self.assertEqual(
            main.FREE_MODELS["openrouter"],
            (
                "qwen/qwen3-coder:free",
                "qwen/qwen-2.5-coder-32b-instruct:free",
                "meta-llama/llama-3.3-70b-instruct:free",
            ),
        )


class DatabaseCommandTests(unittest.TestCase):
    def _make_database(self, workspace: Path, name: str = "hl_funding.db") -> Path:
        database = workspace / name
        with sqlite3.connect(database) as connection:
            connection.execute(
                "CREATE TABLE funding (id INTEGER PRIMARY KEY, token TEXT)"
            )
            connection.executemany(
                "INSERT INTO funding (token) VALUES (?)",
                [(f"token-{index}",) for index in range(30)],
            )
        return database

    def test_tables_show_schema_and_row_count_for_default_and_selected_db(self):
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory)
            self._make_database(workspace)
            self._make_database(workspace, "other.sqlite")
            output = io.StringIO()
            console = main.Console(file=output, width=100, color_system=None)
            with (
                patch.object(main, "WORKSPACE_DIR", directory),
                patch.object(main, "CONSOLE", console),
            ):
                main._handle_db_command("")
                main._handle_db_command("other.sqlite tables")

            rendered = output.getvalue()
            self.assertIn("funding", rendered)
            self.assertIn("id, token", rendered)
            self.assertIn("30", rendered)
            self.assertEqual(rendered.count("Database tables"), 2)

    def test_query_output_is_aligned_and_capped_at_25_rows_by_default(self):
        with tempfile.TemporaryDirectory() as directory:
            self._make_database(Path(directory))
            output = io.StringIO()
            console = main.Console(file=output, width=100, color_system=None)
            with (
                patch.object(main, "WORKSPACE_DIR", directory),
                patch.object(main, "CONSOLE", console),
            ):
                main._handle_db_command(
                    "SELECT id, token FROM funding ORDER BY id"
                )

            rendered = output.getvalue()
            self.assertIn("Query results", rendered)
            self.assertIn("token-0", rendered)
            self.assertIn("token-24", rendered)
            self.assertNotIn("token-25", rendered)
            self.assertIn("first 25 rows", rendered)
            self.assertRegex(rendered, r"\bid\b.*\btoken\b")

    def test_select_with_limit_honors_requested_result_count(self):
        with tempfile.TemporaryDirectory() as directory:
            self._make_database(Path(directory))
            output = io.StringIO()
            console = main.Console(file=output, width=100, color_system=None)
            with (
                patch.object(main, "WORKSPACE_DIR", directory),
                patch.object(main, "CONSOLE", console),
            ):
                main._handle_db_command(
                    "SELECT id FROM funding ORDER BY id LIMIT 27"
                )
            rendered = output.getvalue()
            self.assertIn("27", rendered)
            self.assertNotIn("first 25 rows", rendered)

    def test_write_ddl_and_multiple_statements_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            database = self._make_database(Path(directory))
            with patch.object(main, "WORKSPACE_DIR", directory):
                for query in (
                    "DELETE FROM funding",
                    "WITH rows AS (SELECT * FROM funding) DELETE FROM funding",
                    "CREATE TABLE injected (value TEXT)",
                    "PRAGMA user_version",
                    "SELECT * FROM funding; DELETE FROM funding",
                ):
                    with self.subTest(query=query):
                        with self.assertRaises(main.AssistantError):
                            main._display_database_query(database, query)

            with sqlite3.connect(database) as connection:
                self.assertEqual(
                    connection.execute("SELECT COUNT(*) FROM funding").fetchone()[0],
                    30,
                )

    def test_database_resolution_rejects_traversal_external_and_symlink(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            workspace = root / "workspace"
            workspace.mkdir()
            outside = root / "outside.db"
            sqlite3.connect(outside).close()
            (workspace / "linked.db").symlink_to(outside)
            with patch.object(main, "WORKSPACE_DIR", str(workspace)):
                for filename in ("../outside.db", str(outside), "linked.db"):
                    with self.subTest(filename=filename):
                        with self.assertRaises(main.AssistantError):
                            main._resolve_database_target(filename)

    def test_database_output_is_redacted(self):
        secret = "database-secret-value-789"
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "hl_funding.db"
            with sqlite3.connect(database) as connection:
                connection.execute("CREATE TABLE records (value TEXT)")
                connection.execute("INSERT INTO records VALUES (?)", (secret,))
            output = io.StringIO()
            console = main.Console(file=output, width=100, color_system=None)
            with (
                patch.object(main, "WORKSPACE_DIR", directory),
                patch.object(main, "CONSOLE", console),
                patch.dict(os.environ, {"DATABASE_SECRET": secret}, clear=True),
            ):
                main._handle_db_command("SELECT value FROM records")

            self.assertNotIn(secret, output.getvalue())
            self.assertIn("[redacted]", output.getvalue())

    def test_displayed_database_errors_are_redacted(self):
        secret = "database-error-secret-789"
        with tempfile.TemporaryDirectory() as directory:
            with sqlite3.connect(Path(directory) / "hl_funding.db") as connection:
                connection.execute("CREATE TABLE records (id INTEGER)")
            output = io.StringIO()
            console = main.Console(file=output, width=100, color_system=None)
            with (
                patch.object(main, "WORKSPACE_DIR", directory),
                patch.object(main, "CONSOLE", console),
                patch.dict(
                    os.environ,
                    {
                        "GEMINI_API_KEY": "gemini-test-key",
                        "DATABASE_SECRET": secret,
                    },
                    clear=True,
                ),
                patch.object(main.Prompt, "ask", side_effect=[
                    f'/db SELECT "{secret}" FROM records', "/exit"
                ]),
                patch.object(main.CodingAssistant, "respond") as respond,
            ):
                self.assertEqual(main.main(), 0)

            self.assertNotIn(secret, output.getvalue())
            self.assertIn("[redacted]", output.getvalue())
            respond.assert_not_called()

    def test_db_command_is_local_and_documented(self):
        with (
            patch.dict(os.environ, {"GEMINI_API_KEY": "gemini-test-key"}, clear=True),
            patch.object(main.Prompt, "ask", side_effect=[
                "/db tables", "/help", "/exit"
            ]),
            patch.object(main, "_handle_db_command") as handle_db,
            patch.object(main.CodingAssistant, "respond") as respond,
            patch.object(main.CONSOLE, "print") as console_print,
        ):
            self.assertEqual(main.main(), 0)

        handle_db.assert_called_once_with("tables")
        respond.assert_not_called()
        output = "\n".join(str(args[0]) for args, _ in console_print.call_args_list)
        self.assertIn("/db [file.db]", output)
        self.assertIn("/db [file.db] tables", output)


class ScriptSpecTests(unittest.TestCase):
    def setUp(self):
        self.audit_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.audit_directory.cleanup)
        for name, filename in (
            ("AUDIT_LEDGER_PATH", "audit_ledger.jsonl"),
            ("AUDIT_HEAD_PATH", "audit_ledger.head"),
        ):
            patcher = patch.object(
                main, name, Path(self.audit_directory.name) / filename
            )
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_registration_normalization_duplicates_and_clear(self):
        with patch.object(main.CONSOLE, "print"):
            assistant = main.CodingAssistant()
            assistant.add_spec_rule("contains:  import pathlib ")
            assistant.add_spec_rule("not_contains:eval(")
            assistant.add_spec_rule("def:main")
            assistant.add_spec_rule("Use a main guard")
            assistant.add_spec_rule("def:main")

            self.assertEqual(assistant.active_specs, [
                "contains:import pathlib",
                "not_contains:eval(",
                "def:main",
                "Use a main guard",
            ])
            with self.assertRaisesRegex(main.AssistantError, "function name"):
                assistant.add_spec_rule("def:not-valid")
            with self.assertRaisesRegex(main.AssistantError, "after `contains:`"):
                assistant.add_spec_rule("contains:")

            assistant.clear_spec_rules()

        self.assertEqual(assistant.active_specs, [])

    def test_validator_checks_syntax_text_rules_and_ast_function_names(self):
        rules = [
            "contains:import pathlib",
            "not_contains:eval(",
            "def:main",
            "def:async_task",
        ]
        valid_code = (
            "import pathlib\n"
            "def main():\n    return pathlib.Path('.')\n"
            "async def async_task():\n    return None\n"
        )
        self.assertEqual(main.validate_script_specs(valid_code, rules), [])

        violations = main.validate_script_specs(
            "def helper():\n    eval('1')\n", rules
        )
        self.assertTrue(any("contains:import pathlib" in item for item in violations))
        self.assertTrue(any("not_contains:eval(" in item for item in violations))
        self.assertTrue(any("def:main" in item for item in violations))
        self.assertTrue(any("def:async_task" in item for item in violations))
        self.assertEqual(
            main.validate_script_specs("def broken(:\n", []),
            ["Python syntax: invalid syntax at line 1 (candidate must parse)"],
        )

    def test_plain_text_rules_are_mandatory_in_code_and_repair_prompt(self):
        prompt = main._code_system_prompt(["Use a main guard"])
        self.assertIn("mandatory requirements", prompt)
        self.assertIn("- Use a main guard", prompt)

    def test_spec_repair_rechecks_each_candidate_and_accepts_compliant_result(self):
        assistant = Mock()
        assistant.active_specs = ["contains:required"]
        with (
            patch.object(
                main, "_request_spec_fix",
                side_effect=["print('still missing')", "print('required')"],
            ) as repair,
            patch.object(main.CONSOLE, "print"),
        ):
            result = main._ensure_spec_compliance(assistant, "print('initial')")

        self.assertEqual(result, "print('required')")
        self.assertEqual(repair.call_count, 2)
        self.assertIn("contains:required", repair.call_args_list[0].args[2][0])

    def test_exhausted_spec_repairs_never_save_show_or_run_candidate(self):
        assistant = Mock()
        assistant.active_specs = ["def:required"]
        with (
            patch.object(
                main, "_request_spec_fix", return_value="print('still missing')"
            ) as repair,
            patch.object(main, "_save_code") as save,
            patch.object(main, "_show_code") as show,
            patch.object(main, "_run_script") as run,
            patch.object(main.Prompt, "ask") as prompt,
            patch.object(main.CONSOLE, "print") as console_print,
        ):
            main._handle_generated_code(assistant, "print('initial')")

        self.assertEqual(repair.call_count, main.MAX_SPEC_REPAIRS)
        save.assert_not_called()
        show.assert_not_called()
        run.assert_not_called()
        prompt.assert_not_called()
        panels = [
            args[0] for args, _ in console_print.call_args_list
            if args and isinstance(args[0], main.Panel)
        ]
        violation_panels = [
            panel for panel in panels if panel.title == "SPEC VIOLATION"
        ]
        self.assertEqual(len(violation_panels), main.MAX_SPEC_REPAIRS + 1)
        self.assertTrue(all("def:required" in str(panel.renderable)
                            for panel in violation_panels))

    def test_spec_commands_are_local_visible_and_clear_rules(self):
        with (
            patch.dict(os.environ, {"GEMINI_API_KEY": "gemini-test-key"}, clear=True),
            patch.object(main.Prompt, "ask", side_effect=[
                "/spec def:main", "/specs", "/spec clear", "/help", "/exit"
            ]),
            patch.object(main.CONSOLE, "print") as console_print,
        ):
            self.assertEqual(main.main(), 0)

        output = "\n".join(str(args[0]) for args, _ in console_print.call_args_list)
        self.assertIn("/spec <rule>", output)
        self.assertIn("max_lines:<N>", output)
        self.assertIn("/specs", output)
        self.assertIn("Active script specifications", output)
        self.assertIn("def:main", output)
        self.assertIn("Cleared 1 active specification", output)


class ConversationContextTests(unittest.TestCase):
    def _assistant(self):
        with patch.dict(
            os.environ, {"GEMINI_API_KEY": "gemini-test-key"}, clear=True
        ):
            assistant = main.CodingAssistant()
        self.assertTrue(assistant.provider)
        return assistant

    def test_turn_pruning_preserves_active_system_and_user_request(self):
        assistant = self._assistant()
        assistant.messages = []
        for number in range(7):
            assistant.messages.extend([
                {"role": "user", "content": f"old user {number}"},
                {"role": "assistant", "content": f"old answer {number}"},
            ])
        assistant.messages.append({"role": "user", "content": "current request"})

        response = Mock()
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(return_value=False)
        response.read.return_value = json.dumps({
            "choices": [{"message": {"content": "current answer"}}]
        }).encode()
        with (
            patch.object(
                main.urllib.request, "urlopen", return_value=response
            ) as urlopen,
            patch.object(main.CONSOLE, "print") as console_print,
        ):
            assistant.complete(is_code=False)

        request = urlopen.call_args.args[0]
        payload = json.loads(request.data.decode("utf-8"))
        self.assertEqual(payload["messages"][0], {
            "role": "system", "content": main.SYSTEM_PROMPT
        })
        self.assertEqual(len(payload["messages"]), 12)
        self.assertEqual(payload["messages"][-1], {
            "role": "user", "content": "current request"
        })
        self.assertEqual(payload["messages"][1]["content"], "old user 2")
        self.assertTrue(any(
            "pruned 2 older turns" in str(args[0])
            for args, _ in console_print.call_args_list
        ))

    def test_token_pruning_removes_oldest_completed_turns(self):
        assistant = self._assistant()
        assistant.messages = []
        for number in range(3):
            assistant.messages.extend([
                {"role": "user", "content": f"user {number} " + "u" * 4000},
                {"role": "assistant", "content": f"answer {number} " + "a" * 4000},
            ])
        assistant.messages.append({"role": "user", "content": "current"})

        with patch.object(main.CONSOLE, "print"):
            removed = assistant._prune_history()

        self.assertEqual(removed, 1)
        self.assertEqual(assistant._completed_turn_count(assistant.messages), 2)
        self.assertEqual(assistant.messages[0]["content"][:7], "user 1 ")
        self.assertEqual(assistant.messages[-1]["content"], "current")
        self.assertLessEqual(
            assistant._estimated_tokens(assistant.messages),
            main.MAX_CONTEXT_TOKENS,
        )

    def test_code_response_is_compacted_only_in_history(self):
        assistant = self._assistant()
        code = "print('full response')\n" * 120
        completion = main.Completion(
            f"```python\n{code}```", "gemini", "model", None, None
        )
        with (
            patch.object(assistant, "_request", return_value=completion),
            patch.object(main.CONSOLE, "print"),
            tempfile.TemporaryDirectory() as directory,
        ):
            live_completion = assistant.respond("write a program", is_code=True)
            saved_script = Path(directory) / "saved.py"
            with patch.object(main, "SCRIPT_PATH", saved_script):
                main._save_code(main.extract_code(live_completion.text))
                saved_content = saved_script.read_text(encoding="utf-8")

        stored_response = assistant.messages[-1]["content"]
        self.assertLessEqual(len(stored_response), main.MAX_HISTORY_CONTENT_CHARS)
        self.assertTrue(stored_response.endswith(main.HISTORY_TRUNCATION_MARKER))
        self.assertEqual(live_completion.text, f"```python\n{code}```")
        self.assertEqual(saved_content, code)

    def test_traceback_request_is_full_for_api_then_compacted_in_history(self):
        assistant = self._assistant()
        request_text = (
            "Use the traceback below to fix this.\nCaptured stderr / traceback:\n"
            + "failure detail " * 200
        )
        completion = main.Completion("```python\nprint('fixed')\n```", "gemini", "model", None, None)
        seen_request = []

        def capture_request(provider, model):
            seen_request.append(assistant.messages[-1]["content"])
            return completion

        with (
            patch.object(assistant, "_request", side_effect=capture_request),
            patch.object(main.CONSOLE, "print"),
        ):
            assistant.respond(request_text, is_code=True)

        self.assertEqual(seen_request, [request_text])
        self.assertLessEqual(len(assistant.messages[0]["content"]), 1500)
        self.assertTrue(
            assistant.messages[0]["content"].endswith(
                main.HISTORY_TRUNCATION_MARKER
            )
        )

    def test_context_command_reports_limits_and_clear_resets_history(self):
        with (
            patch.dict(
                os.environ, {"GEMINI_API_KEY": "gemini-test-key"}, clear=True
            ),
            patch.object(main.Prompt, "ask", side_effect=[
                "/context", "/help", "/clear", "/exit"
            ]),
            patch.object(main.CONSOLE, "print") as console_print,
        ):
            self.assertEqual(main.main(), 0)

        output = "\n".join(str(args[0]) for args, _ in console_print.call_args_list)
        self.assertIn("/context", output)
        self.assertIn("/load <filename>", output)
        self.assertIn("Retained completed turns: 0 / 6", output)
        self.assertIn("Estimated history tokens: 0 / 6000", output)
        self.assertIn("Conversation context cleared", output)


if __name__ == "__main__":
    unittest.main()
