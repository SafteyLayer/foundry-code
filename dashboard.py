"""Local, read-only governance dashboard for Foundry-Guard."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from collections import deque
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sqlite3
import subprocess
from typing import Any
from urllib.parse import urlsplit

import main


ROOT_DIR = Path(__file__).resolve().parent
POLICY_PATH = ROOT_DIR / "policies.json"
LEDGER_PATH = ROOT_DIR / "audit_ledger.jsonl"
DATABASE_PATH = ROOT_DIR / "hl_funding.db"
DEMO_TIMEOUT_SECONDS = 30
MAX_DEMO_OUTPUT_CHARS = 16000
ALERT_LIMIT = 25


HTML_PAGE = r"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="dark">
  <title>Foundry-Guard · Governance</title>
  <style>
    :root {
      color-scheme: dark;
      --bg: #090b10; --surface: #11151d; --surface-2: #171d27;
      --line: #252d3a; --text: #f2f5fa; --muted: #97a2b3;
      --green: #5be0a1; --red: #ff737e; --amber: #f6c66b;
      --blue: #82b8ff; --radius: 18px;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0; min-height: 100vh; color: var(--text);
      background: radial-gradient(ellipse at 12% -10%, #18263a 0, transparent 38%),
                  radial-gradient(ellipse at 100% 0%, #211a2a 0, transparent 30%), var(--bg);
    }
    .shell { width: min(1440px, calc(100% - 40px)); margin: auto; padding: 42px 0 64px; }
    header { display: flex; align-items: flex-start; justify-content: space-between; gap: 20px; margin-bottom: 28px; }
    .eyebrow { color: var(--blue); text-transform: uppercase; letter-spacing: .16em; font-size: 11px; font-weight: 700; }
    h1 { margin: 8px 0 7px; font-size: clamp(30px, 4vw, 44px); letter-spacing: -.045em; }
    .subtitle { margin: 0; color: var(--muted); font-size: 14px; }
    button {
      border: 1px solid #5989c9; color: #f8fbff; cursor: pointer; border-radius: 12px;
      background: linear-gradient(180deg, #3379cb, #205da5); padding: 12px 17px;
      font: inherit; font-size: 13px; font-weight: 700; box-shadow: 0 8px 24px #102d4c88;
    }
    button:hover { filter: brightness(1.13); }
    button:disabled { opacity: .6; cursor: wait; }
    .grid { display: grid; grid-template-columns: repeat(12, 1fr); gap: 16px; }
    .card {
      min-width: 0; border: 1px solid #ffffff12; border-radius: var(--radius);
      background: linear-gradient(145deg, #151a23ee, #10141bee);
      box-shadow: 0 18px 50px #0003; backdrop-filter: blur(14px); padding: 21px;
    }
    .kpis { grid-column: 1 / -1; display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; padding: 13px; }
    .metric { padding: 15px 17px; border-radius: 13px; background: #ffffff05; border: 1px solid #ffffff0a; }
    .metric-label { display: block; color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: .12em; }
    .metric-value { display: block; margin-top: 12px; font-size: 26px; font-weight: 700; letter-spacing: -.04em; }
    .metric-value.status { font-size: 16px; letter-spacing: .02em; }
    .good { color: var(--green); } .bad { color: var(--red); } .warn { color: var(--amber); }
    .policies { grid-column: 1 / -1; }
    .audit { grid-column: span 7; } .alerts { grid-column: span 5; }
    .section-head { display: flex; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 17px; }
    h2 { margin: 0; font-size: 17px; letter-spacing: -.02em; }
    .section-note { color: var(--muted); font-size: 11px; }
    .policy-list { display: grid; grid-template-columns: repeat(auto-fit, minmax(230px, 1fr)); gap: 11px; }
    .policy { background: #080b10a8; border: 1px solid var(--line); border-radius: 14px; padding: 15px; }
    .policy.default { border-color: #8e6d32; background: linear-gradient(145deg, #251e12aa, #11151d); }
    .policy-title { display: flex; justify-content: space-between; align-items: center; margin-bottom: 13px; font-size: 13px; font-weight: 700; }
    .deny { color: var(--amber); font-size: 10px; text-transform: uppercase; letter-spacing: .1em; }
    .rule { margin-top: 10px; }
    .rule-label { display: block; color: var(--muted); font-size: 10px; text-transform: uppercase; letter-spacing: .1em; margin-bottom: 6px; }
    .badges { display: flex; flex-wrap: wrap; gap: 5px; }
    .badge { overflow-wrap: anywhere; background: #222b38; border: 1px solid #ffffff0d; border-radius: 7px; padding: 4px 7px; color: #cbd5e2; font: 11px ui-monospace, SFMono-Regular, Menlo, monospace; }
    .badge.allow { color: var(--green); background: #123124; }
    .badge.deny-badge { color: var(--red); background: #351b21; }
    .table-wrap { overflow-x: auto; }
    table { border-collapse: collapse; width: 100%; font-size: 12px; }
    th { color: var(--muted); text-align: left; font-size: 10px; text-transform: uppercase; letter-spacing: .1em; font-weight: 600; }
    th, td { padding: 11px 9px; border-bottom: 1px solid #ffffff0d; vertical-align: top; }
    td { color: #dbe2eb; }
    .event { display: inline-block; border-radius: 6px; padding: 4px 6px; background: #1c2c40; color: var(--blue); font: 10px ui-monospace, monospace; white-space: nowrap; }
    .event.failed_spec_validation { background: #39251a; color: var(--amber); }
    .hash { color: #8996a8; font: 10px ui-monospace, monospace; white-space: nowrap; }
    .empty { color: var(--muted); text-align: center; padding: 28px 10px; font-size: 13px; }
    .alerts-table td:nth-child(2) { font-weight: 700; }
    .demo-output { display: none; margin-top: 16px; border-radius: 12px; padding: 14px; background: #080b10; border: 1px solid var(--line); }
    .demo-output.visible { display: block; }
    .demo-output pre { white-space: pre-wrap; overflow-wrap: anywhere; color: #cbd5e2; font: 12px/1.55 ui-monospace, SFMono-Regular, Menlo, monospace; margin: 0; max-height: 360px; overflow: auto; }
    .notice { color: var(--amber); font-size: 12px; margin-top: 12px; }
    footer { margin-top: 19px; color: #788394; font-size: 11px; text-align: right; }
    @media (max-width: 850px) { .audit, .alerts { grid-column: 1 / -1; } }
    @media (max-width: 600px) {
      .shell { width: min(100% - 24px, 1440px); padding-top: 26px; }
      header { flex-direction: column; } button { width: 100%; }
      .kpis { grid-template-columns: repeat(2, 1fr); }
      .metric { padding: 13px; } .metric-value { font-size: 22px; }
      .card { padding: 16px; }
    }
  </style>
</head>
<body>
  <main class="shell">
    <header>
      <div>
        <div class="eyebrow">Foundry-Guard · Local control plane</div>
        <h1>Governance overview</h1>
        <p class="subtitle">Read-only view of policy boundaries, audit integrity, and governed agent telemetry.</p>
      </div>
      <button id="demo-button" type="button">Run Live Security Demo</button>
    </header>
    <div class="grid">
      <section class="card kpis" aria-label="Security metrics">
        <div class="metric"><span class="metric-label">Audit chain</span><span id="chain" class="metric-value status">Loading…</span></div>
        <div class="metric"><span class="metric-label">Governed executions</span><span id="executions" class="metric-value">—</span></div>
        <div class="metric"><span class="metric-label">Blocked policy / spec</span><span id="blocked" class="metric-value">—</span></div>
        <div class="metric"><span class="metric-label">Active policies</span><span id="policy-count" class="metric-value">—</span></div>
      </section>
      <section class="card policies">
        <div class="section-head"><h2>Tool capability matrix</h2><span class="section-note">Policy rules · default denies access</span></div>
        <div id="policies" class="policy-list"><div class="empty">Loading policy rules…</div></div>
      </section>
      <section class="card audit">
        <div class="section-head"><h2>Audit stream</h2><span class="section-note">Latest 25 records · hashes shortened</span></div>
        <div id="audit" class="table-wrap"><div class="empty">Loading audit records…</div></div>
      </section>
      <section class="card alerts">
        <div class="section-head"><h2>Alert telemetry</h2><span class="section-note">Read-only · latest signals</span></div>
        <div id="alerts" class="table-wrap"><div class="empty">Loading alerts…</div></div>
      </section>
    </div>
    <div id="notice" class="notice" role="status"></div>
    <section id="demo-output" class="demo-output" aria-live="polite">
      <div class="section-head"><h2>Security demo output</h2><span id="demo-result" class="section-note"></span></div>
      <pre id="demo-text"></pre>
    </section>
    <footer id="updated">Connecting to local status endpoint…</footer>
  </main>
  <script>
    const el = (id) => document.getElementById(id);
    const text = (value) => value === null || value === undefined ? "—" : String(value);
    function cell(value, className) {
      const node = document.createElement("td");
      if (className) node.className = className;
      node.textContent = text(value);
      return node;
    }
    function table(headers, rows, className = "") {
      const wrap = document.createElement("div");
      wrap.className = "table-wrap";
      if (!rows.length) {
        const empty = document.createElement("div");
        empty.className = "empty"; empty.textContent = "No records available.";
        wrap.append(empty); return wrap;
      }
      const tbl = document.createElement("table"); if (className) tbl.className = className;
      const thead = document.createElement("thead"), hr = document.createElement("tr");
      headers.forEach((label) => { const th = document.createElement("th"); th.textContent = label; hr.append(th); });
      thead.append(hr); tbl.append(thead);
      const body = document.createElement("tbody");
      rows.forEach((values) => {
        const tr = document.createElement("tr");
        values.forEach((value) => {
          if (value && typeof value === "object" && value.badge) {
            const td = document.createElement("td"), badge = document.createElement("span");
            badge.className = "event " + value.className; badge.textContent = value.badge; td.append(badge); tr.append(td);
          } else tr.append(cell(value, value && value.className));
        });
        body.append(tr);
      });
      tbl.append(body); wrap.append(tbl); return wrap;
    }
    function badges(values, allowed) {
      const wrap = document.createElement("div"); wrap.className = "badges";
      (Array.isArray(values) && values.length ? values : [allowed ? "none" : "deny all"]).forEach((value) => {
        const item = document.createElement("span");
        item.className = "badge " + (allowed ? "allow" : "deny-badge");
        item.textContent = String(value); wrap.append(item);
      });
      return wrap;
    }
    function renderPolicies(policies) {
      const host = el("policies"); host.replaceChildren();
      const entries = Object.entries(policies || {});
      if (!entries.length) { host.innerHTML = '<div class="empty">No policy file or policy entries are available.</div>'; return; }
      entries.forEach(([name, policy]) => {
        const card = document.createElement("article"); card.className = "policy" + (name === "default" ? " default" : "");
        const title = document.createElement("div"); title.className = "policy-title";
        const label = document.createElement("span"); label.textContent = name; title.append(label);
        if (name === "default") { const deny = document.createElement("span"); deny.className = "deny"; deny.textContent = "Deny by default"; title.append(deny); }
        card.append(title);
        [["Domains", policy.domains, Array.isArray(policy.domains) && policy.domains.length > 0],
         ["Write paths", policy.write_paths, Array.isArray(policy.write_paths) && policy.write_paths.length > 0],
         ["Subprocess", [policy.allow_subprocess ? "Allowed" : "Blocked"], !!policy.allow_subprocess]].forEach(([caption, values, allowed]) => {
          const row = document.createElement("div"); row.className = "rule";
          const heading = document.createElement("span"); heading.className = "rule-label"; heading.textContent = caption;
          row.append(heading, badges(values, allowed)); card.append(row);
        });
        host.append(card);
      });
    }
    function renderStatus(data) {
      const auditStatus = data.audit || {};
      el("chain").textContent = auditStatus.valid ? "CHAIN VERIFIED" : "INVALID";
      el("chain").className = "metric-value status " + (auditStatus.valid ? "good" : "bad");
      el("executions").textContent = text(data.counts?.governed_executions);
      el("blocked").textContent = text(data.counts?.blocked_events);
      el("policy-count").textContent = text(data.counts?.active_policies);
      renderPolicies(data.policies);
      el("audit").replaceChildren(table(["Timestamp (UTC)", "Event", "Script", "Exit", "SHA-256"], (data.audit?.recent || []).map((row) => [
        row.timestamp_utc, {badge: row.event || "unknown", className: row.event || ""},
        row.script, row.exit_code, {value: row.entry_hash, className: "hash"}
      ])));
      // Keep the hash in a dedicated monospaced cell without inserting ledger text as HTML.
      el("audit").querySelectorAll("tbody tr").forEach((row, index) => {
        const hashCell = row.lastElementChild;
        hashCell.className = "hash";
        hashCell.textContent = text(data.audit.recent[index]?.entry_hash).slice(0, 14) + "…";
      });
      el("alerts").replaceChildren(table(["Time (UTC)", "Coin", "Signal", "Funding"], (data.alerts?.rows || []).map((row) => [
        row.timestamp_utc, row.coin, row.signal_type, row.ann_funding
      ]), "alerts-table"));
      const errors = data.errors || [];
      el("notice").textContent = errors.join(" · ");
      el("updated").textContent = "Last refreshed " + new Date().toLocaleTimeString();
    }
    async function refresh() {
      try {
        const response = await fetch("/api/status", {cache: "no-store"});
        if (!response.ok) throw new Error("Status endpoint returned " + response.status);
        renderStatus(await response.json());
      } catch (error) {
        el("notice").textContent = "Could not load dashboard status: " + error.message;
      }
    }
    el("demo-button").addEventListener("click", async () => {
      const button = el("demo-button"), output = el("demo-output");
      button.disabled = true; button.textContent = "Running security demo…";
      el("demo-text").textContent = "Running the fixed offline demo. This may take up to 30 seconds.";
      el("demo-result").textContent = ""; output.classList.add("visible");
      try {
        const response = await fetch("/api/demo", {method: "POST", headers: {"Content-Type": "application/json"}, body: "{}"});
        const result = await response.json();
        el("demo-text").textContent = result.output || result.error || "The demo returned no output.";
        el("demo-result").textContent = result.timed_out ? "Timed out safely" : (result.returncode === 0 ? "Completed" : "Exit " + text(result.returncode));
        await refresh();
      } catch (error) {
        el("demo-text").textContent = "Could not run demo: " + error.message;
      } finally {
        button.disabled = false; button.textContent = "Run Live Security Demo";
      }
    });
    refresh();
  </script>
</body>
</html>
"""


def _read_policies() -> tuple[dict[str, Any], str | None]:
    try:
        if POLICY_PATH.is_symlink():
            return {}, "Policy file cannot be a symbolic link."
        data = json.loads(POLICY_PATH.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("policy file must contain a JSON object")
        policies = {
            str(name): value for name, value in data.items()
            if isinstance(value, dict)
        }
        return policies, None
    except FileNotFoundError:
        return {}, "Policy file is missing."
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as error:
        return {}, f"Could not read policies: {error}"


def _read_alerts() -> tuple[list[dict[str, Any]], str | None]:
    if DATABASE_PATH.is_symlink():
        return [], "Alert database cannot be a symbolic link."
    if not DATABASE_PATH.is_file():
        return [], None
    try:
        uri = DATABASE_PATH.resolve().as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True, timeout=2)) as connection:
            connection.row_factory = sqlite3.Row
            rows = connection.execute(
                """SELECT timestamp_utc, coin, signal_type, ann_funding,
                          delta_funding, mark_px, oi_usd
                   FROM alerts ORDER BY timestamp_utc DESC LIMIT ?""",
                (ALERT_LIMIT,),
            ).fetchall()
        return [dict(row) for row in rows], None
    except sqlite3.Error as error:
        # A database without the optional alerts table is a valid empty state.
        if "no such table: alerts" in str(error).lower():
            return [], None
        return [], f"Could not read alert telemetry: {error}"
    except OSError as error:
        return [], f"Could not read alert telemetry: {error}"


def _read_recent_audit_entries() -> tuple[list[dict[str, Any]], str | None]:
    """Read the most recent ledger lines independently of chain verification."""
    if LEDGER_PATH.is_symlink():
        return [], "Audit ledger cannot be a symbolic link."
    recent_lines: deque[tuple[int, str]] = deque(maxlen=25)
    try:
        with LEDGER_PATH.open("r", encoding="utf-8") as source:
            for line_number, line in enumerate(source, start=1):
                recent_lines.append((line_number, line))
    except FileNotFoundError:
        return [], None
    except (OSError, UnicodeError) as error:
        return [], f"Could not read recent audit records: {error}"

    entries = []
    for line_number, line in recent_lines:
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            entry = None
        if isinstance(entry, dict):
            entries.append({
                "timestamp_utc": entry.get("timestamp_utc"),
                "event": entry.get("event", "unknown"),
                "script": entry.get("script"),
                "exit_code": entry.get("exit_code"),
                "entry_hash": entry.get("entry_hash"),
            })
        else:
            entries.append({
                "timestamp_utc": None,
                "event": "malformed_record",
                "script": f"Unreadable ledger line {line_number}",
                "exit_code": None,
                "entry_hash": None,
            })
    return entries[::-1], None


def get_status() -> dict[str, Any]:
    """Collect status without writing to the policy, ledger, or alert database."""
    errors: list[str] = []
    policies, policy_error = _read_policies()
    if policy_error:
        errors.append(policy_error)

    try:
        verification = main.verify_audit_ledger()
        verified_entries = verification.get("entries", [])
        if not isinstance(verified_entries, list):
            verified_entries = []
        audit_valid = bool(verification.get("valid"))
        audit_error = verification.get("error")
        audit_line = verification.get("line")
    except Exception as error:  # Surface verifier failures as dashboard state.
        verified_entries = []
        audit_valid = False
        audit_error = f"Could not verify audit chain: {error}"
        audit_line = None
    if audit_error:
        errors.append(f"Audit verification: {audit_error}")

    governed_executions = sum(
        1 for entry in verified_entries if entry.get("event") == "tool_execution"
    )
    blocked_policy = sum(
        1 for entry in verified_entries
        if entry.get("event") == "tool_execution" and entry.get("exit_code") == 77
    )
    failed_specs = sum(
        1 for entry in verified_entries if entry.get("event") == "failed_spec_validation"
    )
    recent, ledger_error = _read_recent_audit_entries()
    if ledger_error:
        errors.append(ledger_error)

    alerts, alert_error = _read_alerts()
    if alert_error:
        errors.append(alert_error)

    return {
        "audit": {
            "valid": audit_valid,
            "line": audit_line,
            "error": audit_error,
            "records": len(verified_entries),
            "recent": recent,
        },
        "counts": {
            "governed_executions": governed_executions,
            "blocked_policy": blocked_policy,
            "failed_specs": failed_specs,
            "blocked_events": blocked_policy + failed_specs,
            "active_policies": sum(1 for name in policies if name != "default"),
        },
        "policies": policies,
        "alerts": {"available": not alert_error and DATABASE_PATH.is_file(), "rows": alerts},
        "errors": errors,
        "generated_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }


class DashboardHandler(BaseHTTPRequestHandler):
    server_version = "FoundryGuardDashboard/1.0"
    sys_version = ""

    def _send(self, status: int, content_type: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8")
        self._send(status, "application/json; charset=utf-8", body)

    def do_GET(self) -> None:
        if self.path == "/":
            self._send(200, "text/html; charset=utf-8", HTML_PAGE.encode("utf-8"))
        elif self.path == "/favicon.ico":
            self._send(204, "image/x-icon", b"")
        elif self.path == "/api/status":
            self._json(200, get_status())
        else:
            self._json(404, {"error": "Not found"})

    def _is_same_origin(self) -> bool:
        origin = self.headers.get("Origin")
        if not origin:
            return False
        try:
            parsed = urlsplit(origin)
            host = self.headers.get("Host", "")
            return (
                parsed.scheme == "http"
                and bool(parsed.netloc)
                and parsed.netloc.lower() == host.lower()
            )
        except ValueError:
            return False

    def do_POST(self) -> None:
        if self.path != "/api/demo":
            self._json(404, {"error": "Not found"})
            return
        if not self._is_same_origin():
            self._json(403, {"error": "Same-origin request required"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if length > 4096:
            self._json(413, {"error": "Request body is too large"})
            return
        if length:
            self.rfile.read(length)  # Ignore caller input; demo arguments are fixed.
        try:
            result = subprocess.run(
                ["python3", "main.py", "--demo"],
                cwd=ROOT_DIR,
                capture_output=True,
                text=True,
                timeout=DEMO_TIMEOUT_SECONDS,
                check=False,
            )
            output = ((result.stdout or "") + (result.stderr or ""))[-MAX_DEMO_OUTPUT_CHARS:]
            self._json(200, {
                "returncode": result.returncode,
                "output": output,
                "timed_out": False,
            })
        except subprocess.TimeoutExpired as error:
            stdout = error.stdout or ""
            stderr = error.stderr or ""
            if isinstance(stdout, bytes):
                stdout = stdout.decode("utf-8", errors="replace")
            if isinstance(stderr, bytes):
                stderr = stderr.decode("utf-8", errors="replace")
            output = (stdout + stderr)[-MAX_DEMO_OUTPUT_CHARS:]
            self._json(504, {
                "returncode": None,
                "output": output,
                "timed_out": True,
                "error": f"Demo exceeded {DEMO_TIMEOUT_SECONDS} seconds.",
            })
        except OSError as error:
            self._json(500, {"returncode": None, "output": "", "error": str(error)})

    def log_message(self, _format: str, *_args: Any) -> None:
        return


def main_cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the local Foundry-Guard dashboard.")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address")
    parser.add_argument("--port", type=int, default=8787, help="HTTP port (default: 8787)")
    args = parser.parse_args(argv)
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    server = ThreadingHTTPServer((args.host, args.port), DashboardHandler)
    server.daemon_threads = True
    print(f"Foundry-Guard dashboard: http://{args.host}:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main_cli())
