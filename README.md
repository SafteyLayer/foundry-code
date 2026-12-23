# Foundry-Code

**Zero-cost, capability-governed AI coding and quant terminal powered by Foundry-Guard — cannot leak .env secrets or execute unverified code.**

Foundry-Code is a Python terminal coding assistant and quantitative-workbench launcher. It routes model requests through configured providers, checks generated scripts against `/spec` rules, and asks before granting AST-proposed script capabilities. Foundry-Guard enforces per-script network, file-write, `.env` read, and subprocess policies at Python runtime.

## 60-second quickstart

```bash
# Clone the repository (replace the URL with your repository URL)
git clone <repository-url> foundry-code
cd foundry-code

# Install the one existing terminal UI dependency
python3 -m pip install 'rich>=13.7,<15'

# Run the deterministic, zero-network security self-test
python3 start.py --demo

# Start the launcher; choose option 1 or wait five seconds
python3 start.py
```

The assistant needs one configured provider to answer model requests. Add provider settings to your environment or Replit Secrets before starting:

| Provider | Configuration | Default model |
| :--- | :--- | :--- |
| Gemini | `GEMINI_API_KEY` | `gemini-3.5-flash-lite` |
| Groq | `GROQ_API_KEY` | `llama-3.3-70b-versatile` |
| OpenRouter | `OPENROUTER_API_KEY` | `qwen/qwen3-coder:free` |
| OpenAI-compatible | `OPENAI_BASE_URL`, optional `OPENAI_API_KEY`, optional `OPENAI_MODEL` | `local-model` |
| Ollama | Reachable `OLLAMA_BASE_URL` (defaults to `http://localhost:11434`), optional `OLLAMA_MODEL` | `qwen2.5-coder:7b` |

Startup selects the first available provider in that order. Ollama discovery uses a 0.2-second local reachability probe. Configure only endpoints you trust. Provider usage may incur charges depending on your account and endpoint.

## Security and execution

- Generated code is syntax-checked and repaired against active specifications before it is offered for execution. `/spec max_lines:<N>` sets a positive file-line ceiling; an over-limit candidate enters the existing bounded repair loop and cannot be saved or offered to Run until it complies.
- The advisory `[Token Guard]` warns when Python source exceeds 250 lines or an AST function exceeds 60 lines. It runs for generated candidates and Python sources inspected with `/load`, `/save`, and `/diff`; it never blocks those commands.
- Before running generated code, Foundry-Code displays an AST-derived capability proposal. Saving it creates or updates the named `policies.json` entry. Declining uses the deny-by-default policy.
- `/tool` asks to save a proposal when the script has no named passport. Existing named passports run without being replaced.
- Foundry-Guard restricts network egress and writes to workspace paths according to the active passport. It blocks reads of `.env`.
- Guarded subprocesses receive only `PATH`, `PYTHONPATH`, `LANG`, `LC_ALL`, and `HOME` when available; provider API keys and other environment variables are excluded. Output is redacted before display or model repair.
- `/audit` verifies the append-only SHA-256 execution chain. The demo runs in a temporary directory and makes no external network requests.
- These are Python-level runtime checks, not an operating-system sandbox. Review scripts before running them.

## Command reference

| Command | Purpose |
| :--- | :--- |
| `/code <prompt>` | Generate or update `workspace_script.py`, validating active specification rules. |
| `/plan <goal>` | Build a bounded 2–4 milestone plan and verify the completed script before review. |
| `/load <file>` | Load a workspace Python file into `workspace_script.py` and the next code request's context. |
| `/diff [file]` | Show a unified diff against the loaded snapshot or a workspace file. |
| `/save <file>` | Save `workspace_script.py`; confirm overwrites and keep the previous bytes in `<file>.bak`. |
| `/undo [file]` | Restore a `.bak` backup and record the rollback in the audit ledger. |
| `/spec <rule>` | Add a requirement: `def:<name>`, `contains:<text>`, `not_contains:<text>`, `max_lines:<N>` (positive integer), or plain text. |
| `/spec clear` | Remove all active specification rules. |
| `/specs` | List active specification rules. |
| `/policy` or `/policy list` | List configured capability passports. |
| `/policy show <file>` | Show a script's named passport or default fallback. |
| `/policy init` | Create a deny-by-default `policies.json` without overwriting an existing file. |
| `/tool <file> [args...]` | Run a workspace Python script through Foundry-Guard and its passport. |
| `/db [file.db] tables` | List tables, columns, and row counts in a workspace SQLite database. |
| `/db [file.db] <SELECT\|WITH query>` | Run a read-only query, capped at 25 rows unless the query has a top-level `LIMIT`. |
| `/audit` | Verify the full SHA-256 chain and display recent audit records. |
| `/model` | List provider availability, default models, and the active selection. |
| `/model gemini` / `/model groq` | Select that configured provider's default model. |
| `/model qwen` | Select OpenRouter's Qwen free model. |
| `/model ollama [model_name]` | Select reachable Ollama and optionally override its model. |
| `/model provider:model-id` | Select a specific model on a configured provider. |
| `/context` | Show retained conversation turns and estimated token usage. |
| `/clear` | Clear conversation history without resetting session usage totals. |
| `/demo` | Run the offline specification, policy, `.env`, and audit self-test. |
| `/help` | Show the in-terminal command and security guide. |
| `/exit` or `/quit` | Exit Foundry-Code. |

## Launcher options

`python3 start.py` opens a five-second menu. Option 1 starts Foundry-Code; options 2–4 run the existing crypto pipeline or local repository scan; option 5 runs the offline security demo. `python3 start.py --demo` starts that demo directly. You can also run `python3 main.py` or `python3 main.py --demo`.

## Included tools

- `hl_funding.py`: Hyperliquid perpetual funding-rate scanner with SQLite logging.
- `signal_watch.py`: Offline funding anomaly and divergence detector.
- `backtest_signals.py`: Measures subsequent mark-price returns for triggered alerts.
- `run_pipeline.py`: Runs the ingest and alert pipeline once or continuously.
- `repo_auditor.py`: Scans the local repository and optionally GitHub for security issues.
