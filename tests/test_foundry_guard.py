import os
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import guard_runner
import main


class RuntimeGuardTests(unittest.TestCase):
    def test_passport_exact_domains_and_empty_domains_block_network(self):
        exact = guard_runner.RuntimeGuard(
            {"allowed.example"}, policy_profile="tool.py"
        )
        exact._check_network_host("allowed.example")
        with self.assertRaisesRegex(
            PermissionError, "BLOCKED_BY_POLICY:.*blocked.example"
        ):
            exact._check_network_host("blocked.example")

        empty = guard_runner.RuntimeGuard(set(), policy_profile="offline.py")
        with self.assertRaisesRegex(
            PermissionError, "BLOCKED_BY_POLICY:.*local network"
        ):
            empty._check_network_host(None)
        with self.assertRaisesRegex(
            PermissionError, "BLOCKED_BY_POLICY:"
        ):
            empty._check_network_host("203.0.113.10")

    def test_passport_write_globs_empty_and_omitted_rules(self):
        with tempfile.TemporaryDirectory() as temporary_root:
            workspace = Path(temporary_root) / "workspace"
            workspace.mkdir()
            allowed = guard_runner.RuntimeGuard(
                set(), workspace, policy_profile="writer.py",
                allowed_write_paths=["reports/*.txt"],
            )
            denied = guard_runner.RuntimeGuard(
                set(), workspace, policy_profile="empty.py",
                allowed_write_paths=[],
            )
            fallback = guard_runner.RuntimeGuard(
                set(), workspace, policy_profile="omitted.py"
            )
            recursive = guard_runner.RuntimeGuard(
                set(), workspace, policy_profile="recursive.py",
                allowed_write_paths=["reports/**/*.txt"],
            )
            self.assertEqual(
                allowed._resolve_write_target("reports/output.txt"),
                workspace / "reports/output.txt",
            )
            with self.assertRaisesRegex(PermissionError, "BLOCKED_BY_POLICY:"):
                allowed._resolve_write_target("other/output.txt")
            with self.assertRaisesRegex(PermissionError, "BLOCKED_BY_POLICY:"):
                allowed._resolve_write_target("reports/nested/output.txt")
            with self.assertRaisesRegex(PermissionError, "BLOCKED_BY_POLICY:"):
                denied._resolve_write_target("output.txt")
            self.assertEqual(
                fallback._resolve_write_target("output.txt"),
                workspace / "output.txt",
            )
            self.assertEqual(
                recursive._resolve_write_target("reports/nested/output.txt"),
                workspace / "reports/nested/output.txt",
            )

    def test_passport_protects_policy_file_and_blocks_subprocess(self):
        with tempfile.TemporaryDirectory() as temporary_root:
            workspace = Path(temporary_root)
            policy_file = workspace / "policies.json"
            policy_file.write_text("{}", encoding="utf-8")
            guard = guard_runner.RuntimeGuard(
                set(), workspace, policy_profile="tool.py",
                allow_subprocess=False,
            )
            with self.assertRaisesRegex(PermissionError, "BLOCKED_BY_POLICY:"):
                guard._resolve_write_target(policy_file)

            guard.install()
            try:
                with self.assertRaisesRegex(
                    PermissionError, "BLOCKED_BY_POLICY: subprocess"
                ):
                    subprocess.run([sys.executable, "-c", "pass"])
            finally:
                guard.restore()
            self.assertEqual(policy_file.read_text(encoding="utf-8"), "{}")

    def test_allowed_domain_connection_passes_and_unapproved_domain_is_blocked(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        server.settimeout(2)
        port = server.getsockname()[1]
        resolved_address = (
            socket.AF_INET,
            socket.SOCK_STREAM,
            socket.IPPROTO_TCP,
            "",
            ("127.0.0.1", port),
        )

        def fake_getaddrinfo(host, requested_port, *args, **kwargs):
            self.assertEqual(host, "allowed.example")
            return [(
                resolved_address[0],
                resolved_address[1],
                resolved_address[2],
                resolved_address[3],
                (resolved_address[4][0], requested_port),
            )]

        guard = guard_runner.RuntimeGuard({"allowed.example"})
        client = None
        try:
            with patch.object(
                guard_runner, "_ORIGINAL_GETADDRINFO", side_effect=fake_getaddrinfo
            ):
                guard.install()
                client = socket.create_connection(("allowed.example", port), timeout=2)
                accepted, _ = server.accept()
                accepted.close()
                client.close()
                client = None

                with self.assertRaisesRegex(
                    PermissionError, "BLOCKED_NETWORK_EGRESS: blocked.example"
                ):
                    socket.create_connection(("blocked.example", port), timeout=1)
        finally:
            if client is not None:
                client.close()
            guard.restore()
            server.close()

    def test_unapproved_domain_is_rejected_before_dns_lookup(self):
        guard = guard_runner.RuntimeGuard({"allowed.example"})
        with patch.object(
            guard_runner,
            "_ORIGINAL_GETADDRINFO",
            side_effect=AssertionError("DNS lookup must not happen"),
        ):
            with self.assertRaisesRegex(
                PermissionError, "BLOCKED_NETWORK_EGRESS: blocked.example"
            ):
                guard.guarded_getaddrinfo(
                    "blocked.example", 443, socket.AF_INET, socket.SOCK_STREAM
                )

    def test_unapproved_hostname_lookup_and_udp_send_are_blocked(self):
        guard = guard_runner.RuntimeGuard({"allowed.example"})
        with patch.object(
            guard_runner,
            "_ORIGINAL_GETHOSTBYNAME",
            side_effect=AssertionError("DNS lookup must not happen"),
        ):
            with self.assertRaisesRegex(
                PermissionError, "BLOCKED_NETWORK_EGRESS: blocked.example"
            ):
                guard.guarded_gethostbyname("blocked.example")

        datagram = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        guard.install()
        try:
            with self.assertRaisesRegex(
                PermissionError, "BLOCKED_NETWORK_EGRESS: 203.0.113.10"
            ):
                datagram.sendto(b"blocked", ("203.0.113.10", 53))
        finally:
            guard.restore()
            datagram.close()

    def test_writes_are_limited_to_workspace_and_protected_files(self):
        with tempfile.TemporaryDirectory() as temporary_root:
            root = Path(temporary_root)
            workspace = root / "workspace"
            workspace.mkdir()
            outside = root / "outside.txt"
            protected = workspace / "main.py"
            protected.write_text("keep", encoding="utf-8")

            guard = guard_runner.RuntimeGuard(set(), workspace)
            guard.install()
            try:
                inside = workspace / "generated.txt"
                with open(inside, "w", encoding="utf-8") as stream:
                    stream.write("allowed")
                self.assertEqual(inside.read_text(encoding="utf-8"), "allowed")

                with self.assertRaisesRegex(
                    PermissionError, "BLOCKED_FILE_WRITE:"
                ):
                    open(outside, "w", encoding="utf-8")

                with self.assertRaisesRegex(
                    PermissionError, "BLOCKED_FILE_WRITE:"
                ):
                    open(protected, "w", encoding="utf-8")

                with self.assertRaisesRegex(
                    PermissionError, "BLOCKED_FILE_WRITE:"
                ):
                    Path(outside).write_text("blocked", encoding="utf-8")
            finally:
                guard.restore()

            self.assertEqual(protected.read_text(encoding="utf-8"), "keep")
            self.assertFalse(outside.exists())

    def test_low_level_file_open_cannot_escape_workspace(self):
        with tempfile.TemporaryDirectory() as temporary_root:
            root = Path(temporary_root)
            workspace = root / "workspace"
            workspace.mkdir()
            outside = root / "outside.txt"
            guard = guard_runner.RuntimeGuard(set(), workspace)
            flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC

            with self.assertRaisesRegex(PermissionError, "BLOCKED_FILE_WRITE:"):
                guard.guarded_os_open(outside, flags, 0o600)
            self.assertFalse(outside.exists())

    def test_runner_reports_write_policy_block_without_running_outside_write(self):
        with tempfile.TemporaryDirectory() as temporary_root:
            workspace = Path(temporary_root)
            runner = workspace / "guard_runner.py"
            script = workspace / "workspace_script.py"
            outside = workspace.parent / f"{workspace.name}-outside.txt"
            shutil.copy2(Path(guard_runner.__file__), runner)
            script.write_text(
                "from pathlib import Path\n"
                "Path('../" + outside.name + "').write_text('blocked')\n",
                encoding="utf-8",
            )

            result = subprocess.run(
                [sys.executable, str(runner), str(script)],
                cwd=workspace,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
                env={"PATH": os.environ.get("PATH", "")},
            )

            self.assertEqual(result.returncode, 77)
            self.assertIn("BLOCKED_FILE_WRITE:", result.stderr)
            self.assertFalse(outside.exists())

    def test_runner_executes_selected_workspace_script_and_forwards_arguments(self):
        with tempfile.TemporaryDirectory() as temporary_root:
            workspace = Path(temporary_root)
            runner = workspace / "guard_runner.py"
            script = workspace / "selected.py"
            shutil.copy2(Path(guard_runner.__file__), runner)
            script.write_text(
                "import sys\nprint(repr(sys.argv[1:]))\n", encoding="utf-8"
            )

            result = subprocess.run(
                [sys.executable, str(runner), str(script), "two words", "third"],
                cwd=workspace,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
                env={"PATH": os.environ.get("PATH", "")},
            )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("['two words', 'third']", result.stdout)

    def test_runner_blocks_writes_to_the_audit_ledger(self):
        with tempfile.TemporaryDirectory() as temporary_root:
            workspace = Path(temporary_root)
            runner = workspace / "guard_runner.py"
            script = workspace / "selected.py"
            ledger = workspace / "audit_ledger.jsonl"
            ledger.write_text("keep this record\n", encoding="utf-8")
            shutil.copy2(Path(guard_runner.__file__), runner)
            script.write_text(
                "from pathlib import Path\n"
                "Path('audit_ledger.jsonl').write_text('tampered\\n')\n",
                encoding="utf-8",
            )

            result = subprocess.run(
                [sys.executable, str(runner), str(script)],
                cwd=workspace,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
                env={"PATH": os.environ.get("PATH", "")},
            )

            self.assertEqual(result.returncode, 77)
            self.assertIn("BLOCKED_FILE_WRITE:", result.stderr)
            self.assertEqual(ledger.read_text(encoding="utf-8"), "keep this record\n")

    def test_runner_reports_passport_violation_as_guarded_execution_failure(self):
        with tempfile.TemporaryDirectory() as temporary_root:
            workspace = Path(temporary_root)
            runner = workspace / "guard_runner.py"
            script = workspace / "selected.py"
            shutil.copy2(Path(guard_runner.__file__), runner)
            script.write_text(
                "from pathlib import Path\n"
                "Path('blocked.txt').write_text('no')\n",
                encoding="utf-8",
            )
            environment = {
                "PATH": os.environ.get("PATH", ""),
                "FOUNDRY_GUARD_POLICY_PROFILE": "selected.py",
                "FOUNDRY_GUARD_WRITE_PATHS": "[]",
                "FOUNDRY_GUARD_ALLOW_SUBPROCESS": "0",
                "ALLOWED_DOMAINS": "",
            }
            result = subprocess.run(
                [sys.executable, str(runner), str(script)],
                cwd=workspace,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
                env=environment,
            )
            self.assertEqual(result.returncode, 77)
            self.assertIn("BLOCKED_BY_POLICY:", result.stderr)
            self.assertFalse((workspace / "blocked.txt").exists())

    def test_runner_protects_policy_file_without_a_matching_passport(self):
        with tempfile.TemporaryDirectory() as temporary_root:
            workspace = Path(temporary_root)
            runner = workspace / "guard_runner.py"
            script = workspace / "selected.py"
            policies = workspace / "policies.json"
            policies.write_text('{"default": {}}\n', encoding="utf-8")
            shutil.copy2(Path(guard_runner.__file__), runner)
            script.write_text(
                "from pathlib import Path\n"
                "Path('policies.json').unlink()\n",
                encoding="utf-8",
            )
            result = subprocess.run(
                [sys.executable, str(runner), str(script)],
                cwd=workspace,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
                env={"PATH": os.environ.get("PATH", "")},
            )
            self.assertEqual(result.returncode, 77)
            self.assertIn("BLOCKED_BY_POLICY:", result.stderr)
            self.assertTrue(policies.exists())


class AllowedDomainSelectionTests(unittest.TestCase):
    def test_prompt_and_configured_baseline_domains_form_run_allowlist(self):
        with patch.dict(
            os.environ,
            {main.BASELINE_DOMAINS_ENV: "internal.example,invalid/path"},
            clear=True,
        ):
            domains = main.configured_allowed_domains(
                "Call https://api.vendor.example/v2 and docs.other.example."
            )

        self.assertEqual(
            domains,
            (
                "api.coingecko.com",
                "api.hyperliquid.xyz",
                "api.vendor.example",
                "docs.other.example",
                "internal.example",
            ),
        )


if __name__ == "__main__":
    unittest.main()
