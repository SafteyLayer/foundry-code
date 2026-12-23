import io
import json
import os
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

import guard_runner
import main
import start


class ProviderRoutingTests(unittest.TestCase):
    def test_startup_selects_the_first_available_provider_in_priority_order(self):
        all_settings = {
            "GEMINI_API_KEY": "gemini",
            "GROQ_API_KEY": "groq",
            "OPENROUTER_API_KEY": "router",
            "OPENAI_BASE_URL": "http://127.0.0.1:9999/v1",
            "OPENAI_API_KEY": "custom",
            "OLLAMA_BASE_URL": "http://127.0.0.1:11434",
        }
        cases = (
            ({"GEMINI_API_KEY": "gemini"}, "gemini"),
            ({
                "GROQ_API_KEY": "groq",
                "OPENROUTER_API_KEY": "router",
                "OPENAI_BASE_URL": "http://127.0.0.1:9999/v1",
                "OPENAI_API_KEY": "custom",
                "OLLAMA_BASE_URL": "http://127.0.0.1:11434",
            }, "groq"),
            ({
                "OPENROUTER_API_KEY": "router",
                "OPENAI_BASE_URL": "http://127.0.0.1:9999/v1",
                "OPENAI_API_KEY": "custom",
                "OLLAMA_BASE_URL": "http://127.0.0.1:11434",
            }, "openrouter"),
            ({
                "OPENAI_BASE_URL": "http://127.0.0.1:9999/v1",
                "OPENAI_API_KEY": "custom",
                "OLLAMA_BASE_URL": "http://127.0.0.1:11434",
            }, "openai"),
            ({"OLLAMA_BASE_URL": "http://127.0.0.1:11434"}, "ollama"),
            ({
                "OPENAI_BASE_URL": all_settings["OPENAI_BASE_URL"],
                "OPENAI_API_KEY": all_settings["OPENAI_API_KEY"],
            }, "openai"),
        )
        for settings, expected in cases:
            with self.subTest(expected=expected):
                with (
                    patch.dict(os.environ, settings, clear=True),
                    patch.object(main, "_ollama_is_reachable", return_value=True),
                ):
                    assistant = main.CodingAssistant()
                    self.assertEqual(assistant.provider, expected)

        with (
            patch.dict(os.environ, all_settings, clear=True),
            patch.object(main, "_ollama_is_reachable", return_value=True),
        ):
            self.assertEqual(main.CodingAssistant().provider, "gemini")

    def test_custom_and_ollama_endpoints_have_expected_models_and_auth(self):
        custom = {
            "OPENAI_BASE_URL": "https://models.example/v1/",
            "OPENAI_MODEL": "custom-coder",
        }
        with patch.object(main, "_ollama_is_reachable", return_value=False):
            keys, configs = main._discover_providers(custom)
        self.assertEqual(keys["openai"], "local")
        self.assertEqual(
            configs["openai"]["endpoint"],
            "https://models.example/v1/chat/completions",
        )
        self.assertEqual(configs["openai"]["default_model"], "custom-coder")

        ollama = {"OLLAMA_BASE_URL": "http://127.0.0.1:11434"}
        with patch.object(main, "_ollama_is_reachable", return_value=True):
            keys, configs = main._discover_providers(ollama)
        self.assertIn("ollama", keys)
        self.assertEqual(keys["ollama"], "")
        self.assertEqual(
            configs["ollama"]["endpoint"],
            "http://127.0.0.1:11434/v1/chat/completions",
        )
        self.assertEqual(
            configs["ollama"]["default_model"], "qwen2.5-coder:7b"
        )

    def test_model_aliases_select_gemini_groq_qwen_and_ollama(self):
        configs = {
            provider: dict(config) for provider, config in main.PROVIDERS.items()
        }
        configs["ollama"]["endpoint"] = "http://localhost:11434/v1/chat/completions"
        keys = {
            "gemini": "gemini-key", "groq": "groq-key",
            "openrouter": "router-key", "ollama": "",
        }
        with (
            patch.object(main, "_discover_providers", return_value=(keys, configs)),
            patch.object(main.CONSOLE, "print"),
        ):
            assistant = main.CodingAssistant()
            for alias, expected, model in (
                ("gemini", "gemini", "gemini-3.5-flash-lite"),
                ("groq", "groq", "llama-3.3-70b-versatile"),
                ("qwen", "openrouter", "qwen/qwen3-coder:free"),
                ("ollama llama3.2", "ollama", "llama3.2"),
            ):
                with self.subTest(alias=alias):
                    assistant.select_model(alias)
                    self.assertEqual((assistant.provider, assistant.model),
                                     (expected, model))

    def test_http_429_and_503_trigger_provider_failover(self):
        class Response:
            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def read(self):
                return b'{"choices":[{"message":{"content":"fallback"}}]}'

        for status in (429, 503):
            with self.subTest(status=status):
                with (
                    patch.dict(os.environ, {
                        "GEMINI_API_KEY": "gemini-key",
                        "GROQ_API_KEY": "groq-key",
                    }, clear=True),
                    patch.object(main, "_ollama_is_reachable", return_value=False),
                    patch.object(main.CONSOLE, "print"),
                ):
                    assistant = main.CodingAssistant()
                    first_error = urllib.error.HTTPError(
                        "https://generativelanguage.googleapis.com/test",
                        status, "retry later", {}, io.BytesIO(b"retry"),
                    )
                    with patch.object(
                        main.urllib.request,
                        "urlopen",
                        side_effect=[first_error, Response()],
                    ) as urlopen:
                        completion = assistant.complete(is_code=True)

                    self.assertEqual(completion.provider, "groq")
                    self.assertEqual(completion.text, "fallback")
                    self.assertEqual(urlopen.call_count, 2)
                    self.assertTrue(
                        urlopen.call_args_list[0].args[0].full_url.startswith(
                            "https://generativelanguage.googleapis.com/"
                        )
                    )
                    self.assertTrue(
                        urlopen.call_args_list[1].args[0].full_url.startswith(
                            "https://api.groq.com/"
                        )
                    )


class CapabilityPassportTests(unittest.TestCase):
    def test_ast_infers_literal_domains_writes_and_subprocess(self):
        source = (
            "from pathlib import Path\n"
            "import subprocess\n"
            "URL = 'https://api.vendor.example/v1/items'\n"
            "open('reports/output.csv', 'w').write('x')\n"
            "Path('cache/state.bin').write_bytes(b'x')\n"
            "subprocess.run(['echo', 'safe'])\n"
            "open('../outside.txt', 'w')\n"
            "open('.env', 'r').read()\n"
        )
        self.assertEqual(main.propose_passport(source), {
            "domains": ["api.vendor.example"],
            "write_paths": ["cache/state.bin", "reports/output.csv"],
            "allow_subprocess": True,
        })

    def test_passport_save_and_decline_preserve_deny_by_default(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "policies.json").write_text(json.dumps({
                "default": {
                    "domains": [], "write_paths": [], "allow_subprocess": False,
                }
            }), encoding="utf-8")
            with (
                patch.object(main, "WORKSPACE_DIR", directory),
                patch.object(main.CONSOLE, "print"),
                patch.object(main.Confirm, "ask", return_value=True),
            ):
                profile, policy = main._select_passport_for_run(
                    "report.py",
                    "from pathlib import Path\n"
                    "Path('reports/out.csv').write_text('data')\n"
                    "URL='https://reports.example/api'\n",
                )
            self.assertEqual(profile, "report.py")
            self.assertEqual(policy["domains"], ["reports.example"])
            self.assertEqual(policy["write_paths"], ["reports/out.csv"])
            saved = json.loads((root / "policies.json").read_text())
            self.assertIn("report.py", saved)
            self.assertIn("default", saved)

            with (
                patch.object(main, "WORKSPACE_DIR", directory),
                patch.object(main.CONSOLE, "print"),
                patch.object(main.Confirm, "ask", return_value=False),
            ):
                profile, policy = main._select_passport_for_run(
                    "declined.py", "open('denied.txt', 'w')\n"
                )
            self.assertEqual(profile, "default")
            self.assertEqual(policy, {
                "domains": [], "write_paths": [], "allow_subprocess": False,
            })
            self.assertNotIn(
                "declined.py", json.loads((root / "policies.json").read_text())
            )

    def test_env_reads_are_blocked_with_the_required_permission_error(self):
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory)
            (workspace / ".env").write_text("LOCAL_ONLY=1\n", encoding="utf-8")
            guard = guard_runner.RuntimeGuard(set(), workspace, "demo.py")
            guard.install()
            try:
                with self.assertRaises(PermissionError) as raised:
                    (workspace / ".env").read_text(encoding="utf-8")
            finally:
                guard.restore()
            self.assertEqual(
                str(raised.exception),
                "BLOCKED_BY_POLICY: reading .env is not allowed",
            )

    def test_generated_run_saves_named_proposal_before_execution(self):
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory)
            script = workspace / "workspace_script.py"
            completed = main.subprocess.CompletedProcess(
                args=["python"], returncode=0, stdout="", stderr=""
            )
            with (
                patch.object(main, "WORKSPACE_DIR", directory),
                patch.object(main, "SCRIPT_PATH", script),
                patch.object(main.CONSOLE, "print"),
                patch.object(main.Confirm, "ask", return_value=True),
                patch.object(main.Prompt, "ask", return_value="r"),
                patch.object(main, "_run_script", return_value=completed) as run,
            ):
                main._handle_generated_code(
                    main.CodingAssistant.__new__(main.CodingAssistant),
                    "from pathlib import Path\n"
                    "Path('reports/out.txt').write_text('ok')\n",
                    prevalidated=True,
                )
            args = run.call_args.args
            self.assertEqual(args[0], ())
            self.assertEqual(args[1], "workspace_script.py")
            self.assertEqual(args[2]["write_paths"], ["reports/out.txt"])
            self.assertIn(
                "workspace_script.py",
                json.loads((workspace / "policies.json").read_text()),
            )

    def test_unregistered_tool_acceptance_saves_and_uses_its_passport(self):
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory)
            (workspace / "policies.json").write_text(json.dumps({
                "default": {
                    "domains": [], "write_paths": [], "allow_subprocess": False,
                }
            }), encoding="utf-8")
            (workspace / "report.py").write_text(
                "import urllib.request\n"
                "urllib.request.urlopen('https://api.report.example/data')\n"
                "open('reports/output.csv', 'w')\n",
                encoding="utf-8",
            )
            completed = main.subprocess.CompletedProcess(
                args=["python"], returncode=0, stdout="", stderr=""
            )
            with (
                patch.object(main, "WORKSPACE_DIR", directory),
                patch.object(main.CONSOLE, "print"),
                patch.object(main.Confirm, "ask", return_value=True),
                patch.object(
                    main, "_run_guarded_script", return_value=completed
                ) as run,
            ):
                main._handle_tool_command("report.py")

            environment = run.call_args.args[2]
            self.assertEqual(environment, ("api.report.example",))
            self.assertEqual(run.call_args.args[4], "report.py")
            self.assertEqual(
                run.call_args.args[5]["write_paths"], ["reports/output.csv"]
            )
            policies = json.loads((workspace / "policies.json").read_text())
            self.assertEqual(policies["report.py"]["domains"], ["api.report.example"])


class OfflineDemoTests(unittest.TestCase):
    def test_main_and_launcher_demo_paths_run_without_provider_secrets(self):
        output = io.StringIO()
        console = main.Console(
            file=output, width=120, color_system=None,
            theme=main.Theme({
                "info": "cyan", "success": "green", "warning": "yellow",
                "error": "bold red",
            }),
        )
        with (
            patch.dict(os.environ, {}, clear=True),
            patch.object(main, "CONSOLE", console),
        ):
            self.assertEqual(main.main(["--demo"]), 0)
        self.assertIn("/spec repair before execution passed", output.getvalue())
        self.assertIn("Audit chain verified", output.getvalue())

        with patch.object(
            start.subprocess, "run",
            return_value=start.subprocess.CompletedProcess([], 0),
        ) as run:
            self.assertEqual(start.main(["--demo"]), 0)
        self.assertEqual(run.call_args.args[0][-1], "--demo")


if __name__ == "__main__":
    unittest.main()
