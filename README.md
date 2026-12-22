# Dolphin AI + Foundry-Guard

A zero-cost, capability-governed Python AI coding and telemetry workstation. Dolphin AI pairs free-tier LLM routing (`gemini-3.5-flash-lite` + OpenRouter `:free` fallbacks) with deterministic **Foundry-Guard** runtime containment, AST/invariant contract verification (`/spec`), per-tool security passports (`policies.json`), and a tamper-evident SHA-256 execution ledger (`audit_ledger.jsonl`).

> **Product roles:** Dolphin AI is a developer-facing, sandboxed CLI coding and quant workbench. Foundry-Guard is the separate drop-in B2B runtime broker and MCP proxy for production agents.

## Core Architecture & Security Guarantees

- **Zero-Cost Inference & Context Management:** Hard-locked to free-tier models with real-time token/cost accounting and deterministic sliding-window pruning (`/context`, 6 turns / 6,000 tokens).
- **Foundry-Guard Runtime Containment (`guard_runner.py`):**
  - Strips `os.environ` secrets before executing generated or saved scripts (`PATH`, `PYTHONPATH`, `LANG`, `LC_ALL`, `HOME` only).
  - Redacts sensitive patterns and workspace paths from `stdout`/`stderr` before terminal display or LLM repair.
  - Enforces Python-level socket egress allowlists and workspace-confined file-write protections (`main.py`, `guard_runner.py`, `policies.json`, and `audit_ledger.jsonl` are write-protected).
- **Per-Tool Security Passports (`policies.json` + `/policy`):** Deny-by-default capability matrix restricting individual scripts to exact `domains`, relative `write_paths` globs, and `allow_subprocess` permissions.
- **Contract-Checked Generation (`/spec` & `/plan`):** Validates `ast.parse` syntax and deterministic structural invariants (`def:`, `contains:`, `not_contains:`) with bounded 3-attempt auto-repair before exposing code to `[R]un`.
- **Transparent Editing & Rollback (`/load`, `/diff`, `/save`, `/undo`):** Displays color-coded unified diffs before execution/save, creates automatic `.bak` snapshots on overwrite, and supports one-command rollback.
- **Tamper-Evident Audit Ledger (`audit_ledger.jsonl` + `/audit`):** Append-only SHA-256 hash-chained log recording code candidates, spec failures, confirmed saves, rollbacks, and governed `/tool` executions.
- **Read-Only Telemetry Analytics (`/db`):** Executes bounded `SELECT`/`WITH` queries in SQLite read-only URI mode (`mode=ro`).

## Quickstart

```bash
# Launch interactive menu (defaults to Dolphin AI after 5s)
python start.py

# Or start Dolphin AI directly
python main.py
```

### CLI Commands

| Command | Purpose |
| :--- | :--- |
| `/code <prompt>` | Generate or patch `workspace_script.py` against active `/spec` rules |
| `/plan <goal>` | Decompose a goal into 2–4 milestones, build iteratively, and verify `/spec` contracts |
| `/load <file>` | Load a workspace script into `workspace_script.py` and conversation context |
| `/diff [file]` | View color-coded unified line diffs against the loaded or baseline script |
| `/save <file>` | Save `workspace_script.py` to `<file>` (automatically backing up existing files to `.bak`) |
| `/undo [file]` | Restore `<file>` from `<file>.bak` and record a `rollback_restore` audit event |
| `/spec <rule>` | Add an invariant (`def:<fn>`, `contains:<str>`, `not_contains:<str>`, or plain text) |
| `/policy [cmd]` | Manage per-tool capability passports (`init`, `list`, `show <file>`) |
| `/tool <file> [args]` | Execute a saved script under Foundry-Guard and its `policies.json` passport |
| `/db [sql]` | Inspect SQLite tables or run read-only `SELECT`/`WITH` queries on `hl_funding.db` |
| `/audit` | Verify the full SHA-256 hash chain in `audit_ledger.jsonl` and show recent entries |

## Included Zero-Dependency Tools

- **`hl_funding.py`:** Hyperliquid perpetual funding rate scanner (`OI >= $5M`, `24h Vol >= $1M`) with SQLite logging (`hl_funding.db`) and startup delta seeding.
- **`signal_watch.py`:** Offline anomaly & divergence detector (`EXTREME_FUNDING`, `FUNDING_SPIKE`, `SHORT_SQUEEZE_SETUP`) writing deduplicated alerts to `hl_funding.db`.
- **`backtest_signals.py`:** Measures `+1h`, `+4h`, and `+24h` mark-price returns following triggered alerts in `hl_funding.db`.
- **`run_pipeline.py`:** Automated ingest + alert runner (`--once` or `--interval N` continuous loop).
- **`repo_auditor.py`:** Concurrent local & GitHub security scanner with regex secret detection, Shannon entropy analysis, secret masking, and `.json`/`.md` report export.
