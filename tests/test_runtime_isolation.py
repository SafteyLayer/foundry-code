import os
import subprocess
import unittest
from pathlib import Path
from unittest.mock import Mock, call, patch

import main


class RuntimeIsolationTests(unittest.TestCase):
    def test_script_receives_only_the_five_approved_environment_values(self):
        parent_environment = {
            "PATH": "/usr/bin",
            "PYTHONPATH": "/workspace/lib",
            "LANG": "en_US.UTF-8",
            "LC_ALL": "C.UTF-8",
            "HOME": "/home/test",
            "GEMINI_API_KEY": "secret-key-value",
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
            },
        )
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
                side_effect=["patched one", "patched two", "patched three"],
            ) as repair,
            patch.object(main, "_save_code") as save,
            patch.object(main, "_show_code"),
            patch.object(main.CONSOLE, "print") as console_print,
        ):
            main._handle_generated_code(assistant, "original")

        self.assertEqual(run.call_count, 4)
        self.assertEqual(repair.call_count, main.MAX_TRACEBACK_REPAIRS)
        self.assertEqual(save.call_args_list[-3:], [
            call("patched one"), call("patched two"), call("patched three")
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

        run.assert_called_once_with()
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
                    "patched one", "patched two", main.AssistantError("offline")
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
                call("openrouter", "qwen/qwen-2.5-coder-32b-instruct:free"),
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
        self.assertEqual(main.PROVIDER_ORDER, ("gemini", "openrouter"))
        self.assertEqual(
            main.FREE_MODELS["openrouter"],
            (
                "qwen/qwen-2.5-coder-32b-instruct:free",
                "meta-llama/llama-3.3-70b-instruct:free",
            ),
        )


if __name__ == "__main__":
    unittest.main()
