import hashlib
import json
from http.server import ThreadingHTTPServer
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import dashboard
import main


class DashboardRouteTests(unittest.TestCase):
    def setUp(self):
        self.temporary = self.enterContext(tempfile.TemporaryDirectory())
        root = Path(self.temporary)
        self.policy_path = root / "policies.json"
        self.ledger_path = root / "audit_ledger.jsonl"
        self.head_path = root / "audit_ledger.head"
        self.db_path = root / "hl_funding.db"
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
        request = Request(
            self.url + path, data=body, method=method, headers=headers or {},
        )
        return urlopen(request, timeout=3)

    def test_home_serves_self_contained_dashboard(self):
        response = self._request("/")
        self.assertEqual(response.status, 200)
        html = response.read().decode("utf-8")
        self.assertIn("Run Live Security Demo", html)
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
                "/api/demo", method="POST", body=b'{"command":"touch pwned"}',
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


if __name__ == "__main__":
    unittest.main()
