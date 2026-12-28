import hashlib
import errno
import json
from http.server import ThreadingHTTPServer
from pathlib import Path
import socket
import sqlite3
import subprocess
import tempfile
import threading
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import dashboard
import main


class FakeAssistant:
    instances = []

    def __init__(self):
        self.provider_configs = {
            "gemini": {"default_model": "gemini-3.5-flash-lite"},
        }
        self.keys = {"gemini": "mock"}
        self.provider = "gemini"
        self.model = "gemini-3.5-flash-lite"
        self.messages = []
        self.active_specs = []
        self.total_input_tokens = 0
        self.total_output_tokens = 0
        self.loaded_script_context = None
        self.loaded_script_target = None
        self.loaded_script_snapshot = None
        self.previous_working_script_snapshot = None
        self.plan_baseline_snapshot = None
        self.plan_baseline_target = None
        self.latest_script_target = None
        self.responses = []
        type(self).instances.append(self)

    def ensure_configured(self):
        return None

    def respond(self, text, *, is_code):
        self.messages.append({"role": "user", "content": text})
        if self.responses:
            completion = self.responses.pop(0)
        else:
            completion = main.Completion(
                "Mock assistant response",
                self.provider,
                self.model,
                3,
                2,
            )
        self.total_input_tokens += completion.input_tokens or 0
        self.total_output_tokens += completion.output_tokens or 0
        self.messages.append({"role": "assistant", "content": completion.text})
        return completion

    select_model = main.CodingAssistant.select_model


class DashboardRouteTests(unittest.TestCase):
    def setUp(self):
        self.temporary = self.enterContext(tempfile.TemporaryDirectory())
        root = Path(self.temporary)
        dashboard.SESSION_STATES.clear()
        FakeAssistant.instances.clear()
        self.policy_path = root / "policies.json"
        self.ledger_path = root / "audit_ledger.jsonl"
        self.head_path = root / "audit_ledger.head"
        self.db_path = root / "hl_funding.db"
        self.script_path = root / "workspace_script.py"
        self.script_path.write_text('print("workspace")\n', encoding="utf-8")
        self.unrelated_path = root / "keep-me.txt"
        self.unrelated_path.write_text("leave unchanged\n", encoding="utf-8")
        self.policy_path.write_text(json.dumps({
            "default": {"domains": [], "write_paths": [], "allow_subprocess": False},
            "example_tool.py": {
                "domains": ["example.com"],
                "write_paths": ["output.txt"],
                "allow_subprocess": True,
            },
        }), encoding="utf-8")
        self._write_ledger([
            ("tool_execution", "runner.py", 0),
            ("tool_execution", "blocked.py", 77),
            ("failed_spec_validation", "candidate.py", None),
        ])
        with sqlite3.connect(self.db_path) as connection:
            connection.execute("""CREATE TABLE alerts (
                timestamp_utc TEXT, coin TEXT, signal_type TEXT,
                ann_funding REAL, delta_funding REAL, mark_px REAL, oi_usd REAL
            )""")
            connection.execute(
                "INSERT INTO alerts VALUES (?, ?, ?, ?, ?, ?, ?)",
                ("2026-12-24T12:00:00Z", "BTC", "EXTREME_FUNDING", 55.0, 4.0, 90000.0, 1000.0),
            )
        self.patchers = [
            patch.object(dashboard, "POLICY_PATH", self.policy_path),
            patch.object(dashboard, "LEDGER_PATH", self.ledger_path),
            patch.object(dashboard, "DATABASE_PATH", self.db_path),
            patch.object(main, "AUDIT_LEDGER_PATH", self.ledger_path),
            patch.object(main, "AUDIT_HEAD_PATH", self.head_path),
            patch.object(main, "WORKSPACE_DIR", str(root)),
            patch.object(main, "SCRIPT_PATH", self.script_path),
            patch.object(dashboard.main, "CodingAssistant", FakeAssistant),
        ]
        for patcher in self.patchers:
            patcher.start()
            self.addCleanup(patcher.stop)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), dashboard.DashboardHandler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self._close_server)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        self.cookie = ""
        self.addCleanup(dashboard.SESSION_STATES.clear)

    def _close_server(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def _write_ledger(self, records):
        previous = main.AUDIT_GENESIS_HASH
        entries = []
        for event, script, exit_code in records:
            entry = {
                "timestamp_utc": "2026-12-24T12:00:00Z",
                "event": event,
                "script": script,
                "script_sha256": "a" * 64,
                "exit_code": exit_code,
                "prev_hash": previous,
            }
            entry["entry_hash"] = hashlib.sha256(
                main._canonical_audit_json(entry).encode("utf-8")
            ).hexdigest()
            previous = entry["entry_hash"]
            entries.append(entry)
        self.ledger_path.write_text(
            "".join(main._canonical_audit_json(entry) + "\n" for entry in entries),
            encoding="utf-8",
        )
        self.head_path.write_text(f"{len(entries)} {previous}\n", encoding="ascii")

    def _request(self, path, method="GET", body=None, headers=None):
        request_headers = {"Cookie": self.cookie} if self.cookie else {}
        if method == "POST":
            request_headers.update({
                "Origin": self.url,
                "Content-Type": "application/json",
            })
        request_headers.update(headers or {})
        request = Request(
            self.url + path, data=body, method=method, headers=request_headers,
        )
        try:
            response = urlopen(request, timeout=3)
        except HTTPError as error:
            self._remember_cookie(error)
            raise
        self._remember_cookie(response)
        return response

    def _remember_cookie(self, response):
        cookie = response.headers.get("Set-Cookie", "")
        if cookie:
            self.cookie = cookie.split(";", 1)[0]

    def _json_request(self, path, payload, *, headers=None):
        return self._request(
            path,
            method="POST",
            body=json.dumps(payload).encode("utf-8"),
            headers=headers,
        )

    def _assistant(self):
        session_id = self.cookie.split("=", 1)[1]
        return dashboard.SESSION_STATES[session_id]["assistant"]

    def test_home_serves_self_contained_dashboard(self):
        response = self._request("/")
        self.assertEqual(response.status, 200)
        html = response.read().decode("utf-8")
        self.assertIn("Interactive Studio", html)
        self.assertIn("Run fixed security demo", html)
        self.assertIn("working copy", html)
        self.assertIn("Tool capability matrix", html)
        self.assertIn("Audit stream", html)
        self.assertNotIn("https://", html)

    def test_status_reports_chain_counts_policies_and_alerts_without_writes(self):
        before = {
            path: path.read_bytes()
            for path in (self.policy_path, self.ledger_path, self.head_path, self.db_path)
        }
        payload = json.loads(self._request("/api/status").read())
        self.assertTrue(payload["audit"]["valid"])
        self.assertEqual(payload["counts"], {
            "governed_executions": 2,
            "blocked_policy": 1,
            "failed_specs": 1,
            "blocked_events": 2,
            "active_policies": 1,
        })
        self.assertEqual(payload["policies"]["example_tool.py"]["domains"], ["example.com"])
        self.assertEqual(payload["alerts"]["rows"][0]["coin"], "BTC")
        self.assertEqual(len(payload["audit"]["recent"]), 3)
        self.assertEqual(before, {
            path: path.read_bytes()
            for path in (self.policy_path, self.ledger_path, self.head_path, self.db_path)
        })

    def test_status_handles_missing_policy_ledger_database_and_alert_table(self):
        self.policy_path.unlink()
        self.ledger_path.unlink()
        self.head_path.unlink()
        self.db_path.unlink()
        payload = json.loads(self._request("/api/status").read())
        self.assertTrue(payload["audit"]["valid"])
        self.assertEqual(payload["counts"]["active_policies"], 0)
        self.assertEqual(payload["alerts"]["rows"], [])
        self.assertFalse(payload["alerts"]["available"])
        self.assertTrue(payload["errors"])

    def test_demo_uses_fixed_command_and_returns_captured_output(self):
        with patch.object(
            dashboard.subprocess, "run",
            return_value=subprocess.CompletedProcess(
                ["python3", "main.py", "--demo"], 0, "SHA-256 receipt: abc\n", ""
            ),
        ) as run:
            response = self._request(
                "/api/demo", method="POST", body=b"{}",
                headers={"Origin": self.url, "Content-Type": "application/json"},
            )
        result = json.loads(response.read())
        self.assertEqual(result["returncode"], 0)
        self.assertIn("SHA-256 receipt", result["output"])
        self.assertFalse(result["timed_out"])
        self.assertEqual(run.call_args.args[0], ["python3", "main.py", "--demo"])
        self.assertEqual(run.call_args.kwargs["cwd"], dashboard.ROOT_DIR)
        self.assertIn("timeout", run.call_args.kwargs)

    def test_demo_timeout_returns_captured_output(self):
        timeout = subprocess.TimeoutExpired(
            ["python3", "main.py", "--demo"], 30, output=b"demo started\n"
        )
        with patch.object(dashboard.subprocess, "run", side_effect=timeout):
            with self.assertRaises(HTTPError) as caught:
                self._request(
                    "/api/demo", method="POST", body=b"{}",
                    headers={"Origin": self.url},
                )
        self.assertEqual(caught.exception.code, 504)
        result = json.loads(caught.exception.read())
        self.assertTrue(result["timed_out"])
        self.assertIn("demo started", result["output"])

    def test_demo_rejects_cross_origin_request(self):
        with self.assertRaises(HTTPError) as caught:
            self._request(
                "/api/demo", method="POST", body=b"{}",
                headers={"Origin": "http://evil.example"},
            )
        self.assertEqual(caught.exception.code, 403)

    def test_status_reports_invalid_chain_and_still_shows_recent_record(self):
        lines = self.ledger_path.read_text(encoding="utf-8").splitlines()
        tampered = json.loads(lines[-1])
        tampered["script"] = "tampered.py"
        lines[-1] = json.dumps(tampered)
        self.ledger_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        payload = json.loads(self._request("/api/status").read())
        self.assertFalse(payload["audit"]["valid"])
        self.assertEqual(payload["audit"]["recent"][0]["script"], "tampered.py")
        self.assertIn("entry hash does not match", payload["audit"]["error"])

    def test_missing_alert_table_is_empty_and_read_only(self):
        with sqlite3.connect(self.db_path) as connection:
            connection.execute("DROP TABLE alerts")
        status = dashboard.get_status()
        self.assertEqual(status["alerts"]["rows"], [])
        self.assertTrue(status["alerts"]["available"])

    def test_chat_code_candidate_is_validated_and_returns_diff_and_usage(self):
        self._request("/api/status").read()
        assistant = self._assistant()
        assistant.responses = [main.Completion(
            "```python\ndef main():\n    return 3\n```",
            "gemini", "gemini-3.5-flash-lite", 11, 7,
        )]
        response = self._json_request(
            "/api/chat", {"message": "Write a small Python entry point", "mode": "code"}
        )
        result = json.loads(response.read())
        self.assertEqual(response.status, 200)
        self.assertIn("def main", result["code"])
        self.assertIn("+", result["diff"])
        self.assertEqual(result["added_lines"], 2)
        self.assertEqual(result["turn_usage"], {"input_tokens": 11, "output_tokens": 7})
        self.assertEqual(result["usage"]["total_tokens"], 18)
        self.assertEqual(self.script_path.read_text(encoding="utf-8"), result["code"])
        self.assertIn("code_candidate", [
            entry["event"] for entry in main.verify_audit_ledger()["entries"]
        ])

    def test_chat_contract_repairs_candidate_before_it_becomes_working_code(self):
        self._request("/api/status").read()
        assistant = self._assistant()
        assistant.active_specs = ["def:main"]
        assistant.responses = [
            main.Completion("```python\nprint('missing')\n```", "gemini", "mock", 2, 2),
            main.Completion(
                "```python\ndef main():\n    return 1\n```", "gemini", "mock", 4, 3
            ),
        ]
        result = json.loads(self._json_request(
            "/api/chat", {"message": "Make the requested code", "mode": "code"}
        ).read())
        self.assertIn("def main", result["code"])
        self.assertEqual(len(assistant.responses), 0)
        self.assertEqual(result["usage"]["total_tokens"], 11)

    def test_chat_repair_limit_rejects_noncompliant_code(self):
        self._request("/api/status").read()
        assistant = self._assistant()
        assistant.active_specs = ["def:main"]
        assistant.responses = [
            main.Completion("```python\nprint(1)\n```", "gemini", "mock", 1, 1)
        ] + [
            main.Completion("```python\nprint(2)\n```", "gemini", "mock", 1, 1)
            for _ in range(main.MAX_SPEC_REPAIRS)
        ]
        with self.assertRaises(HTTPError) as caught:
            self._json_request(
                "/api/chat", {"message": "Generate invalid code", "mode": "code"}
            )
        self.assertEqual(caught.exception.code, 422)
        self.assertIn("allowed repairs", json.loads(caught.exception.read())["error"])
        self.assertEqual(self.script_path.read_text(encoding="utf-8"), 'print("workspace")\n')
        events = [entry["event"] for entry in main.verify_audit_ledger()["entries"]]
        self.assertGreaterEqual(events.count("failed_spec_validation"), main.MAX_SPEC_REPAIRS + 1)

    def test_model_selection_and_session_spec_rules(self):
        self._request("/api/status").read()
        result = json.loads(self._json_request(
            "/api/model", {"selection": "gemini"}
        ).read())
        self.assertEqual(result["studio"]["provider"], "gemini")
        self.assertEqual(result["studio"]["model"], "gemini-3.5-flash-lite")
        added = json.loads(self._json_request(
            "/api/spec", {"action": "add", "rule": "max_lines:25"}
        ).read())
        self.assertEqual(added["studio"]["specs"], ["max_lines:25"])
        removed = json.loads(self._json_request(
            "/api/spec", {"action": "remove", "rule": "max_lines:25"}
        ).read())
        self.assertEqual(removed["studio"]["specs"], [])
        with self.assertRaises(HTTPError) as caught:
            self._json_request("/api/model", {"selection": "openrouter:paid-model"})
        self.assertEqual(caught.exception.code, 400)

    def test_session_cookie_keeps_assistant_state_isolated(self):
        first = json.loads(self._request("/api/status").read())
        self._json_request("/api/spec", {"action": "add", "rule": "contains:alpha"}).read()
        first_cookie = self.cookie
        second_request = Request(self.url + "/api/status")
        second_response = urlopen(second_request, timeout=3)
        second = json.loads(second_response.read())
        self.assertTrue(second_response.headers.get("Set-Cookie"))
        self.assertEqual(second["studio"]["specs"], [])
        self.assertEqual(self._assistant().active_specs, ["contains:alpha"])
        self.assertEqual(first["studio"]["specs"], [])
        self.assertNotEqual(first_cookie, second_response.headers["Set-Cookie"].split(";", 1)[0])

    def test_unregistered_run_requires_review_then_records_receipt_and_audit(self):
        self._request("/api/status").read()
        with patch.object(
            dashboard.subprocess, "run",
            return_value=subprocess.CompletedProcess(
                ["guard"], 0, "ran safely\n", "",
            ),
        ) as run:
            review = json.loads(self._json_request("/api/run", {}).read())
            self.assertTrue(review["approval_required"])
            self.assertEqual(review["passport"], {
                "domains": [], "write_paths": [], "allow_subprocess": False,
            })
            run.assert_not_called()
            result = json.loads(self._json_request(
                "/api/run", {
                    "approve_passport": True,
                    "script_sha256": review["script_sha256"],
                }
            ).read())
        digest = hashlib.sha256(self.script_path.read_bytes()).hexdigest()
        self.assertEqual(result["receipt"], digest)
        self.assertEqual(result["returncode"], 0)
        self.assertEqual(result["output"], "ran safely\n")
        self.assertIn("workspace_script.py", main._load_tool_policies())
        self.assertEqual(run.call_args.kwargs["cwd"], self.temporary)
        self.assertEqual(
            [entry["event"] for entry in main.verify_audit_ledger()["entries"]].count("tool_execution"),
            3,
        )

    def test_unregistered_run_can_use_deny_by_default_after_review(self):
        self._request("/api/status").read()
        review = json.loads(self._json_request("/api/run", {}).read())
        with patch.object(
            main, "_run_guarded_script",
            return_value=subprocess.CompletedProcess(["guard"], 77, "", "blocked"),
        ) as run:
            result = json.loads(self._json_request(
                "/api/run", {
                    "approve_passport": False,
                    "script_sha256": review["script_sha256"],
                }
            ).read())
        self.assertEqual(result["policy_profile"], "default")
        self.assertEqual(result["returncode"], 77)
        self.assertEqual(run.call_args.args[3], "tool_execution")
        self.assertEqual(run.call_args.args[4], "default")

    def test_passport_approval_is_invalidated_when_working_code_changes(self):
        self._request("/api/status").read()
        review = json.loads(self._json_request("/api/run", {}).read())
        self.script_path.write_text("print('changed after review')\n", encoding="utf-8")
        with patch.object(main, "_run_guarded_script") as run:
            with self.assertRaises(HTTPError) as caught:
                self._json_request("/api/run", {
                    "approve_passport": True,
                    "script_sha256": review["script_sha256"],
                })
        self.assertEqual(caught.exception.code, 409)
        response = json.loads(caught.exception.read())
        self.assertTrue(response["approval_required"])
        run.assert_not_called()
        self.assertNotIn("workspace_script.py", main._load_tool_policies())

    def test_run_rejects_commands_and_invalid_passport_approval(self):
        self._request("/api/status").read()
        with self.assertRaises(HTTPError) as command_error:
            self._json_request("/api/run", {"command": "python arbitrary.py"})
        self.assertEqual(command_error.exception.code, 400)
        with self.assertRaises(HTTPError) as approval_error:
            self._json_request("/api/run", {"approve_passport": "yes"})
        self.assertEqual(approval_error.exception.code, 400)

    def test_save_requires_overwrite_approval_and_creates_backup(self):
        self._request("/api/status").read()
        target = Path(self.temporary) / "output.py"
        target.write_text("old version\n", encoding="utf-8")
        preview = json.loads(self._json_request(
            "/api/save", {"filename": "output.py"}
        ).read())
        self.assertTrue(preview["overwrite_required"])
        self.assertEqual(target.read_text(encoding="utf-8"), "old version\n")
        with self.assertRaises(HTTPError) as caught:
            self._json_request(
                "/api/save", {
                    "filename": "output.py", "approve_overwrite": True,
                    "expected_sha256": "0" * 64,
                }
            )
        self.assertEqual(caught.exception.code, 409)
        stale = json.loads(caught.exception.read())
        self.assertIn("changed after review", stale["error"])
        saved = json.loads(self._json_request(
            "/api/save", {
                "filename": "output.py", "approve_overwrite": True,
                "expected_sha256": preview["current_sha256"],
            }
        ).read())
        self.assertTrue(saved["saved"])
        self.assertEqual(Path(str(target) + ".bak").read_text(encoding="utf-8"), "old version\n")
        self.assertEqual(target.read_text(encoding="utf-8"), self.script_path.read_text(encoding="utf-8"))
        self.assertEqual(self.unrelated_path.read_text(encoding="utf-8"), "leave unchanged\n")
        self.assertIn("confirmed_save_overwrite", [
            entry["event"] for entry in main.verify_audit_ledger()["entries"]
        ])

    def test_save_creates_new_workspace_file_and_rejects_escape(self):
        self._request("/api/status").read()
        result = json.loads(self._json_request(
            "/api/save", {"filename": "new-result"}
        ).read())
        self.assertTrue(result["saved"])
        self.assertEqual(result["filename"], "new-result.py")
        self.assertTrue((Path(self.temporary) / "new-result.py").is_file())
        with self.assertRaises(HTTPError) as caught:
            self._json_request("/api/save", {"filename": "../outside.py"})
        self.assertEqual(caught.exception.code, 400)
        self.assertEqual(self.unrelated_path.read_text(encoding="utf-8"), "leave unchanged\n")

    def test_undo_restores_backup_and_refreshes_audit_state(self):
        self._request("/api/status").read()
        target = Path(self.temporary) / "saved-output.py"
        target.write_text("before save\n", encoding="utf-8")
        preview = json.loads(self._json_request(
            "/api/save", {"filename": "saved-output.py"}
        ).read())
        self.assertTrue(preview["overwrite_required"])
        preview = json.loads(self._json_request(
            "/api/save", {
                "filename": "saved-output.py", "approve_overwrite": True,
                "expected_sha256": preview["current_sha256"],
            }
        ).read())
        self.assertTrue(preview["saved"])
        undone = json.loads(self._json_request(
            "/api/undo", {"filename": "saved-output.py"}
        ).read())
        self.assertTrue(undone["restored"])
        self.assertEqual(target.read_text(encoding="utf-8"), "before save\n")
        self.assertIn("rollback_restore", [
            entry["event"] for entry in main.verify_audit_ledger()["entries"]
        ])
        status = json.loads(self._request("/api/status").read())
        self.assertTrue(status["audit"]["valid"])

    def test_api_requires_same_origin_and_rejects_unsupported_hosts(self):
        self._request("/api/status").read()
        with self.assertRaises(HTTPError) as caught:
            self._json_request("/api/spec", {"action": "clear"}, headers={
                "Origin": "http://evil.example",
            })
        self.assertEqual(caught.exception.code, 403)
        local = SimpleNamespace(headers={
            "Origin": "http://localhost:5000",
            "Host": "localhost:5000",
        })
        preview = SimpleNamespace(headers={
            "Origin": "https://foundry-user.replit.dev",
            "Host": "foundry-user.replit.dev",
        })
        self.assertTrue(dashboard._same_origin(local))
        self.assertTrue(dashboard._same_origin(preview))
        self.assertFalse(dashboard._same_origin(SimpleNamespace(headers={
            "Origin": "https://foundry-user.replit.dev",
            "Host": "attacker.example",
        })))

    def test_same_origin_accepts_matching_custom_domains_over_https(self):
        def check(origin, host, forwarded=None):
            headers = {"Origin": origin, "Host": host}
            if forwarded is not None:
                headers["X-Forwarded-Host"] = forwarded
            return dashboard._same_origin(SimpleNamespace(headers=headers))

        for domain in ("foundry-code.io", "www.foundry-code.io", "demo.example.org"):
            origin = f"https://{domain}"
            self.assertTrue(check(origin, domain))
            self.assertTrue(check(origin, f"{domain}:443"))
            self.assertTrue(check(origin, "10.0.0.5:5000", domain))
            self.assertTrue(check(origin, "internal", f"{domain}, proxy.internal"))
        for origin, host, forwarded in (
            ("https://evil.example", "foundry-code.io", None),
            ("https://evil.example", "internal", "foundry-code.io"),
            ("https://evil.example", "internal", "foundry-code.io, evil.example"),
            ("https://www.foundry-code.io", "foundry-code.io", None),
            ("https://foundry-code.io.evil.example", "foundry-code.io", None),
            ("https://foundry-code.io:8443", "foundry-code.io", None),
            ("http://foundry-code.io", "foundry-code.io", None),
            ("null", "foundry-code.io", None),
        ):
            with self.subTest(origin=origin, host=host, forwarded=forwarded):
                self.assertFalse(check(origin, host, forwarded))

    def test_custom_domain_requests_are_accepted_by_the_server(self):
        origin = "https://foundry-code.io"
        for headers in (
            {"Origin": origin, "Host": "foundry-code.io"},
            {"Origin": origin, "X-Forwarded-Host": "foundry-code.io"},
        ):
            response = self._json_request(
                "/api/spec", {"action": "clear"}, headers=headers
            )
            self.assertEqual(response.status, 200)
            response.read()

    def test_demo_rejects_arbitrary_command_fields(self):
        with self.assertRaises(HTTPError) as caught:
            self._json_request("/api/demo", {"command": "touch pwned"})
        self.assertEqual(caught.exception.code, 400)

    def test_api_body_size_and_content_type_are_bounded(self):
        with self.assertRaises(HTTPError) as too_large:
            self._request(
                "/api/demo", method="POST",
                body=b" " * (dashboard.MAX_API_BODY_BYTES + 1),
            )
        self.assertEqual(too_large.exception.code, 413)
        with self.assertRaises(HTTPError) as wrong_type:
            self._request(
                "/api/demo", method="POST", body=b"{}",
                headers={"Content-Type": "text/plain"},
            )
        self.assertEqual(wrong_type.exception.code, 400)

    def _completions(self, *texts):
        self._request("/api/status").read()
        assistant = FakeAssistant.instances[-1]
        assistant.responses = [
            main.Completion(text, "gemini", "gemini-3.5-flash-lite", 1, 1)
            for text in texts
        ]
        return assistant

    def test_auto_mode_uses_cli_intent_detection(self):
        self._completions("Plain answer", "```python\nprint('auto')\n```")
        chat = json.load(self._json_request("/api/chat", {"message": "Hello", "mode": "auto"}))
        self.assertEqual(chat["mode"], "chat")
        self.assertNotIn("code", chat)
        code = json.load(self._json_request(
            "/api/chat", {"message": "/code print auto", "mode": "auto"}
        ))
        self.assertEqual(code["mode"], "code")
        self.assertEqual(code["code"], "print('auto')\n")

    def test_plan_mode_saves_only_the_finished_script(self):
        assistant = self._completions(
            '["First step", "Second step"]',
            "```python\nprint('one')\n```",
            "```python\nprint('two')\n```",
        )
        result = json.load(self._json_request("/api/chat", {"message": "Build it", "mode": "plan"}))
        self.assertEqual(result["plan"], ["First step", "Second step"])
        self.assertEqual(result["code"], "print('two')\n")
        self.assertEqual(
            self.script_path.read_text(encoding="utf-8"), "print('two')\n"
        )
        self.assertIn("print('one')", assistant.messages[-2]["content"])

    def test_failed_plan_step_leaves_working_script_unchanged(self):
        broken = "```python\ndef broken(:\n```"
        self._completions(
            '["First step", "Second step"]',
            "```python\nprint('one')\n```",
            *([broken] * (main.MAX_SPEC_REPAIRS + 1)),
        )
        with self.assertRaises(HTTPError) as caught:
            self._json_request("/api/chat", {"message": "Build it", "mode": "plan"})
        self.assertEqual(caught.exception.code, 422)
        self.assertEqual(
            self.script_path.read_text(encoding="utf-8"), 'print("workspace")\n'
        )

    def test_dashboard_cli_uses_loopback_port_5000_and_accepts_overrides(self):
        with patch.object(dashboard, "ThreadingHTTPServer") as server_type:
            server_type.return_value.server_address = ("127.0.0.1", 5000)
            self.assertEqual(dashboard.main_cli([]), 0)
            self.assertEqual(server_type.call_args.args[0], ("127.0.0.1", 5000))
        with patch.object(dashboard, "DualStackThreadingHTTPServer") as server_type:
            server_type.return_value.server_address = ("::", 6123, 0, 0)
            self.assertEqual(
                dashboard.main_cli(["--host", "0.0.0.0", "--port", "6123"]),
                0,
            )
            self.assertEqual(server_type.call_args.args[0], ("::", 6123))
        with patch.object(dashboard, "DualStackThreadingHTTPServer") as server_type:
            server_type.return_value.server_address = ("::", 6124, 0, 0)
            self.assertEqual(
                dashboard.main_cli(["--host", "::", "--port", "6124"]),
                0,
            )
            self.assertEqual(server_type.call_args.args[0], ("::", 6124))

    def test_ipv6_unavailable_falls_back_to_ipv4_server(self):
        with (
            patch.object(
                dashboard,
                "DualStackThreadingHTTPServer",
                side_effect=OSError(errno.EAFNOSUPPORT, "IPv6 unavailable"),
            ) as dual_stack,
            patch.object(dashboard, "ThreadingHTTPServer") as ipv4,
        ):
            server = dashboard._create_http_server("0.0.0.0", 5000)

        dual_stack.assert_called_once_with(("::", 5000), dashboard.DashboardHandler)
        ipv4.assert_called_once_with(("0.0.0.0", 5000), dashboard.DashboardHandler)
        self.assertIs(server, ipv4.return_value)

    def test_dual_stack_server_accepts_ipv4_and_ipv6_connections(self):
        try:
            server = dashboard.DualStackThreadingHTTPServer(
                ("::", 0), dashboard.DashboardHandler
            )
        except OSError as error:
            if error.errno in dashboard.IPV6_UNAVAILABLE_ERRNOS:
                self.skipTest("This environment does not provide IPv6 sockets.")
            raise
        server.daemon_threads = True
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        port = server.server_address[1]
        try:
            self.assertEqual(server.address_family, socket.AF_INET6)
            self.assertEqual(
                server.socket.getsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY),
                0,
            )
            for host in ("127.0.0.1", "::1"):
                with self.subTest(host=host):
                    connection = socket.create_connection((host, port), timeout=2)
                    connection.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


class PublicDemoTests(unittest.TestCase):
    """Reuses the route fixtures without re-running the local-mode tests."""

    setUp = DashboardRouteTests.setUp

    def _public(self, run=False):
        for name, value in (
            ("PUBLIC_DEMO", True), ("PUBLIC_RUN", run),
            ("RATE_LIMITER", dashboard.RateLimiter()),
        ):
            self.enterContext(patch.object(dashboard, name, value))

    def _error(self, path, payload):
        with self.assertRaises(HTTPError) as caught:
            self._json_request(path, payload)
        return caught.exception.code, json.load(caught.exception)["error"]

    def test_save_and_undo_are_forbidden(self):
        self._public()
        for path in ("/api/save", "/api/undo"):
            self.assertEqual(
                self._error(path, {"filename": "x.py"}),
                (403, "Disabled in public demo mode"),
            )
        self.assertFalse((self.script_path.parent / "x.py").exists())

    def test_visitors_get_an_empty_sandbox_and_never_write_the_script(self):
        self._public()
        status = json.load(self._request("/api/status"))
        self.assertTrue(status["public_demo"])
        self.assertEqual(status["working_code"], "")
        assistant = FakeAssistant.instances[-1]
        assistant.responses = [main.Completion(
            "```python\nprint('visitor')\n```", "gemini", "model", 1, 1
        )]
        json.load(self._json_request("/api/chat", {"message": "x", "mode": "code"}))
        self.assertEqual(
            self.script_path.read_text(encoding="utf-8"), 'print("workspace")\n'
        )

    def test_run_is_off_by_default(self):
        self._public()
        with patch.object(main, "_run_guarded_script") as run:
            code, _ = self._error("/api/run", {"approve_passport": True})
        self.assertEqual(code, 403)
        run.assert_not_called()

    def test_enabled_run_is_deny_all_and_never_persists_a_passport(self):
        self._public(run=True)
        before = self.policy_path.read_bytes()
        self._request("/api/status").read()
        next(iter(dashboard.SESSION_STATES.values()))["working_code"] = "print(1)\n"
        completed = subprocess.CompletedProcess([], 0, "1\n", "")
        with patch.object(main, "_run_guarded_script", return_value=completed) as run, \
                patch.object(main, "_save_passport") as save:
            result = json.load(self._json_request(
                "/api/run", {"approve_passport": True, "script_sha256": "0" * 64}
            ))
        self.assertEqual(result["policy_profile"], "default")
        self.assertEqual(run.call_args.args[5], {
            "domains": [], "write_paths": [], "allow_subprocess": False,
        })
        self.assertFalse(run.call_args.args[0].exists())
        save.assert_not_called()
        self.assertEqual(self.policy_path.read_bytes(), before)

    def test_chat_is_limited_per_ip_with_a_sliding_window(self):
        self._public()
        with patch.object(dashboard.time, "monotonic", return_value=1000.0):
            for _ in range(10):
                json.load(self._json_request("/api/chat", {"message": "hi"}))
            code, message = self._error("/api/chat", {"message": "hi"})
            self.assertEqual(code, 429)
            self.assertIn("Run Security Demo", message)
            limiter = dashboard.RATE_LIMITER
            self.assertEqual(limiter.retry_after("203.0.113.9", "chat"), 0)
        with patch.object(dashboard.time, "monotonic", return_value=4601.0):
            json.load(self._json_request("/api/chat", {"message": "hi"}))

    def test_demo_works_and_shares_the_thirty_per_hour_limit(self):
        self._public()
        completed = subprocess.CompletedProcess([], 0, "ok", "")
        with patch.object(dashboard.subprocess, "run", return_value=completed):
            for _ in range(30):
                response = self._json_request("/api/demo", {})
                self.assertEqual(response.status, 200)
                response.read()
            self.assertEqual(self._error("/api/demo", {})[0], 429)

    def test_flag_and_deployment_origins(self):
        with patch.object(dashboard, "PUBLIC_DEMO", False), \
                patch.object(dashboard, "ThreadingHTTPServer") as server, \
                patch.object(dashboard, "_harden_public_process") as harden, \
                patch.object(dashboard, "_serialize_audit_writes"):
            server.return_value.server_address = ("127.0.0.1", 5000)
            dashboard.main_cli(["--public-demo"])
            self.assertTrue(dashboard.PUBLIC_DEMO)
            harden.assert_called_once_with()
        for host in ("studio.replit.app", "studio.replit.dev"):
            self.assertTrue(dashboard._same_origin(SimpleNamespace(headers={
                "Origin": f"https://{host}", "Host": host,
            })))


for _name, _helper in list(vars(DashboardRouteTests).items()):
    if not _name.startswith(("test", "__")) and _name != "setUp":
        setattr(PublicDemoTests, _name, _helper)


if __name__ == "__main__":
    unittest.main()
