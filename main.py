"""A small, API-backed coding assistant for interactive terminal use."""

from __future__ import annotations

import argparse
import ast
from contextlib import closing
from datetime import datetime, timezone
import difflib
import hashlib
import json
import keyword
import os
import re
import shlex
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from unittest.mock import patch

from rich import box
from rich.console import Console
from rich.live import Live
from rich.panel import Panel as RichPanel
from rich.prompt import Confirm, Prompt
from rich.syntax import Syntax
from rich.table import Table
from rich.text import Text
from rich.theme import Theme


CONSOLE = Console(theme=Theme({
    "info": "cyan",
    "success": "green",
    "warning": "yellow",
    "error": "bold red",
}))


class Panel(RichPanel):
    """Use one restrained panel style throughout the terminal interface."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        kwargs.setdefault("box", box.ROUNDED)
        kwargs.setdefault("padding", (0, 1))
        kwargs.setdefault("border_style", "dim cyan")
        if kwargs.get("border_style") == "cyan":
            kwargs["border_style"] = "dim cyan"
        elif kwargs.get("border_style") == "error":
            kwargs["border_style"] = "dim red"
        elif kwargs.get("border_style") == "green":
            kwargs["border_style"] = "dim green"
        elif kwargs.get("border_style") == "warning":
            kwargs["border_style"] = "dim yellow"
        super().__init__(*args, **kwargs)

SYSTEM_PROMPT = (
    "You are a helpful coding assistant. Answer general questions, brainstorming, "
    "and recommendations in natural conversational prose. Do not invent a coding "
    "task or wrap ordinary answers in code fences. Only produce code when the "
    "user explicitly asks for a programming task. Never claim code was executed "
    "unless the user explicitly chose Run and the CLI reports the result."
)
CODE_SYSTEM_PROMPT = (
    "The user explicitly requested code. Return one complete, runnable Python "
    "program inside exactly one fenced code block that starts with ```python on "
    "its own line. Do not put explanations before or after that code block. "
    "For code-fix requests, return the complete corrected program, not a diff. "
    "Never claim code was executed unless the user explicitly chose Run and the "
    "CLI reports the result."
)

PROGRAMMING_KEYWORD_RE = re.compile(
    r"\b(?:python|script|function|class|api|scrape|bot|regex|sql|json|csv|"
    r"async|endpoint|debug|fix|refactor|import)\b|\bdef\s",
    re.I,
)
CODE_ACTION_RE = re.compile(
    r"\b(?:write|create|build|generate|code|implement|make)\b",
    re.I,
)
FORCE_CODE_RE = re.compile(r"^/code(?:\s+|$)", re.I)
WORKSPACE_DIR = os.path.abspath(Path(__file__).resolve().parent)
SCRIPT_PATH = Path(__file__).resolve().with_name("workspace_script.py")
REQUEST_TIMEOUT_SECONDS = 90
SCRIPT_TIMEOUT_SECONDS = 120
MAX_TRACEBACK_REPAIRS = 3
MAX_SPEC_REPAIRS = MAX_TRACEBACK_REPAIRS
MIN_PLAN_STEPS = 2
MAX_PLAN_STEPS = 4
MAX_PLAN_STEP_CHARS = 500
TOKEN_GUARD_MAX_FILE_LINES = 250
TOKEN_GUARD_MAX_FUNCTION_LINES = 60
MAX_CONTEXT_TURNS = 6
MAX_CONTEXT_TOKENS = 6000
MAX_HISTORY_CONTENT_CHARS = 1500
MAX_LOAD_CHARS = 25_000
DEFAULT_DATABASE_NAME = "hl_funding.db"
DEFAULT_DATABASE_ROW_LIMIT = 25
HISTORY_TRUNCATION_MARKER = "... [truncated in history]"
BASELINE_ALLOWED_DOMAINS = ("api.hyperliquid.xyz", "api.coingecko.com")
BASELINE_DOMAINS_ENV = "FOUNDRY_GUARD_BASELINE_DOMAINS"
ALLOWED_DOMAINS_ENV = "ALLOWED_DOMAINS"
RUNNER_PATH = Path(__file__).resolve().with_name("guard_runner.py")
AUDIT_LEDGER_PATH = Path(WORKSPACE_DIR) / "audit_ledger.jsonl"
AUDIT_HEAD_PATH = Path(WORKSPACE_DIR) / "audit_ledger.head"
AUDIT_GENESIS_HASH = "0" * 64
DOMAIN_MENTION_RE = re.compile(
    r"(?<![\w.-])(?P<host>(?:[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?\.)+"
    r"[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?)(?::\d+)?",
    re.I,
)
POLICY_BLOCK_RE = re.compile(
    r"BLOCKED_(?:NETWORK_EGRESS|FILE_WRITE):|BLOCKED_BY_POLICY:", re.I
)
POLICIES_FILENAME = "policies.json"
DEFAULT_TOOL_POLICIES: dict[str, dict[str, Any]] = {
    "default": {
        "domains": [],
        "write_paths": [],
        "allow_subprocess": False,
    },
    "hl_funding.py": {
        "domains": ["api.hyperliquid.xyz"],
        "write_paths": ["hl_funding.db", "hl_funding.db-*"],
        "allow_subprocess": False,
    },
    "signal_watch.py": {
        "domains": [],
        "write_paths": ["hl_funding.db", "hl_funding.db-*"],
        "allow_subprocess": False,
    },
    "backtest_signals.py": {
        "domains": [],
        "write_paths": ["hl_funding.db", "hl_funding.db-*"],
        "allow_subprocess": False,
    },
    "run_pipeline.py": {
        "domains": ["api.hyperliquid.xyz"],
        "write_paths": ["hl_funding.db", "hl_funding.db-*"],
        "allow_subprocess": True,
    },
    "repo_auditor.py": {
        "domains": ["github.com", "githubusercontent.com"],
        "write_paths": ["*.json", "*.md"],
        "allow_subprocess": False,
    },
}
POLICY_PROFILE_ENV = "FOUNDRY_GUARD_POLICY_PROFILE"
POLICY_WRITE_PATHS_ENV = "FOUNDRY_GUARD_WRITE_PATHS"
POLICY_SUBPROCESS_ENV = "FOUNDRY_GUARD_ALLOW_SUBPROCESS"
SCRIPT_ENV_ALLOWLIST = {
    "HOME",
    "LANG",
    "LC_ALL",
    "PATH",
    "PYTHONPATH",
}
SENSITIVE_ENV_NAME_RE = re.compile(
    r"secret|token|key|password|passwd|credential|auth|cookie|private",
    re.I,
)
API_KEY_PATTERNS = (
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b", re.I),
    re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\bya29\.[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\b(?:gsk_|hf_)[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bnvapi-[A-Za-z0-9_-]{20,}\b"),
)

PROVIDERS = {
    "gemini": {
        "key": "GEMINI_API_KEY",
        "default_model": "gemini-3.5-flash-lite",
        "endpoint": (
            "https://generativelanguage.googleapis.com/v1beta/openai/"
            "chat/completions"
        ),
    },
    "groq": {
        "key": "GROQ_API_KEY",
        "default_model": "llama-3.3-70b-versatile",
        "endpoint": "https://api.groq.com/openai/v1/chat/completions",
    },
    "openrouter": {
        "key": "OPENROUTER_API_KEY",
        "default_model": "qwen/qwen3-coder:free",
        "endpoint": "https://openrouter.ai/api/v1/chat/completions",
    },
    "openai": {
        "key": "OPENAI_API_KEY",
        "default_model": "local-model",
        "endpoint": "",
    },
    "ollama": {
        "key": "",
        "default_model": "qwen2.5-coder:7b",
        "endpoint": "",
    },
}
PROVIDER_ORDER = ("gemini", "groq", "openrouter", "openai", "ollama")
FREE_MODELS = {
    "gemini": ("gemini-3.5-flash-lite",),
    "groq": ("llama-3.3-70b-versatile",),
    "openrouter": (
        "qwen/qwen3-coder:free",
        "qwen/qwen-2.5-coder-32b-instruct:free",
        "meta-llama/llama-3.3-70b-instruct:free",
    ),
    "openai": ("local-model",),
    "ollama": ("qwen2.5-coder:7b",),
}
FOUNDRY_CODE_SUBTITLE = (
    "Zero-cost, capability-governed AI coding and quant terminal powered by "
    "Foundry-Guard — cannot leak .env secrets or execute unverified code."
)
FOUNDRY_CODE_GUIDANCE = (
    "Ask naturally, or use /code <prompt> to build a Python script. Review the "
    "diff, then choose Run or Save. Type /help to see commands and security controls."
)
OLLAMA_PROBE_TIMEOUT_SECONDS = 0.2


class AssistantError(Exception):
    """An expected configuration, API, or response error safe to show the user."""


@dataclass
class Completion:
    text: str
    provider: str
    model: str
    input_tokens: int | None
    output_tokens: int | None


def format_guard_badge(policy_profile: str | None) -> Text:
    """Format the concise status shown before guarded script execution."""
    profile = policy_profile or "baseline"
    badge = Text("Foundry-Guard", style="bold green")
    badge.append(" · profile: ", style="dim")
    badge.append(profile, style="cyan")
    return badge


def format_live_ribbon(
    model: str, policy_count: int, audit_valid: bool
) -> Text:
    """Format model, policy, audit, and cost in a single status line."""
    ribbon = Text("model ", style="dim")
    ribbon.append(model or "unavailable", style="cyan")
    ribbon.append("  ·  policies ", style="dim")
    ribbon.append(str(policy_count), style="white")
    ribbon.append("  ·  audit ", style="dim")
    ribbon.append(
        "verified" if audit_valid else "INVALID",
        style="green" if audit_valid else "bold red",
    )
    ribbon.append("  ·  cost $0.00", style="dim")
    return ribbon


def format_usage_line(
    input_tokens: int | None,
    output_tokens: int | None,
    total_input_tokens: int,
    total_output_tokens: int,
) -> Text:
    """Format current and session token counts in one compact dim line."""
    input_label = str(input_tokens) if input_tokens is not None else "n/a"
    output_label = str(output_tokens) if output_tokens is not None else "n/a"
    return Text(
        f"Tokens {input_label} in · {output_label} out  |  "
        f"session {total_input_tokens} in / {total_output_tokens} out",
        style="dim",
    )


def _live_status_ribbon(assistant: CodingAssistant) -> Text:
    """Build the ribbon from validated policies and the verified audit chain."""
    policies = _load_tool_policies()
    audit = verify_audit_ledger()
    return format_live_ribbon(
        f"{assistant.provider}:{assistant.model}",
        len(policies),
        bool(audit["valid"]),
    )


def extract_code(reply: str) -> str:
    """Return only the first Python/unlabelled fenced block, or fail explicitly."""
    match = re.search(r"```(?:python)?\n(.*?)```", reply, re.DOTALL)
    if not match or not match.group(1).strip():
        raise AssistantError(
            "The model did not return a fenced Python code block. "
            "Nothing was saved or executed; ask it to return a complete Python file."
        )
    return match.group(1).strip() + "\n"


def source_line_count(source: str) -> int:
    """Count source lines without treating a final newline as an extra line."""
    return len(source.splitlines())


def token_guard_warnings(source: str) -> list[str]:
    """Return advisory modularity warnings for long Python source and functions."""
    warnings: list[str] = []
    file_lines = source_line_count(source)
    if file_lines > TOKEN_GUARD_MAX_FILE_LINES:
        warnings.append(
            f"[Token Guard] file has {file_lines} lines "
            f"(limit {TOKEN_GUARD_MAX_FILE_LINES}); consider splitting it."
        )
    try:
        tree = ast.parse(source)
    except SyntaxError:
        # The guard is advisory. Syntax validation remains the responsibility of
        # the existing deterministic spec checks.
        return warnings

    oversized_functions = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        end_lineno = getattr(node, "end_lineno", None)
        if not isinstance(end_lineno, int) or end_lineno < node.lineno:
            continue
        function_lines = end_lineno - node.lineno + 1
        if function_lines > TOKEN_GUARD_MAX_FUNCTION_LINES:
            oversized_functions.append(
                (node.lineno, node.name, function_lines)
            )
    for _, name, function_lines in sorted(oversized_functions):
        warnings.append(
            f"[Token Guard] function {name} has {function_lines} lines "
            f"(limit {TOKEN_GUARD_MAX_FUNCTION_LINES}); consider extracting it."
        )
    return warnings


def _show_token_guard_warnings(source: str) -> None:
    for warning in token_guard_warnings(source):
        CONSOLE.print(Text(warning, style="yellow"))


def normalize_spec_rule(rule: str) -> str:
    """Validate and normalize a session-scoped script specification."""
    rule = rule.strip()
    if not rule:
        raise AssistantError("Usage: /spec <rule> or /spec clear")

    if rule.lower().startswith("max_lines"):
        match = re.fullmatch(r"max_lines:\s*([0-9]+)", rule, flags=re.I)
        if not match:
            raise AssistantError(
                "A `max_lines:` rule needs a positive integer, "
                "for example `max_lines:250`."
            )
        try:
            limit = int(match.group(1))
        except ValueError:
            limit = 0
        if limit <= 0:
            raise AssistantError(
                "A `max_lines:` rule needs a positive integer, "
                "for example `max_lines:250`."
            )
        return f"max_lines:{limit}"

    for prefix in ("contains:", "not_contains:", "def:"):
        if rule.lower().startswith(prefix):
            value = rule[len(prefix):].strip()
            if not value:
                raise AssistantError(
                    f"Add a value after `{prefix}`."
                )
            if prefix == "def:" and (
                not value.isidentifier() or keyword.iskeyword(value)
            ):
                raise AssistantError(
                    "A `def:` rule needs a valid Python function name, "
                    "for example `def:main`."
                )
            return f"{prefix}{value}"
    return rule


def validate_script_specs(code: str, rules: list[str]) -> list[str]:
    """Return deterministic Python syntax and structural rule violations."""
    violations: list[str] = []
    try:
        tree = ast.parse(code)
    except SyntaxError as error:
        location = f" at line {error.lineno}" if error.lineno else ""
        violations.append(
            f"Python syntax: {error.msg}{location} (candidate must parse)"
        )
        tree = None

    function_names = {
        node.name
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    } if tree is not None else set()

    for rule in rules:
        if rule.startswith("contains:"):
            required = rule[len("contains:"):]
            if required not in code:
                violations.append(
                    f"{rule} — required text was not found"
                )
        elif rule.startswith("not_contains:"):
            forbidden = rule[len("not_contains:"):]
            if forbidden in code:
                violations.append(
                    f"{rule} — forbidden text was found"
                )
        elif rule.startswith("def:"):
            name = rule[len("def:"):]
            if name not in function_names:
                violations.append(
                    f"{rule} — function `{name}` is not defined"
                )
        elif rule.lower().startswith("max_lines:"):
            try:
                limit = int(rule.split(":", 1)[1])
            except ValueError:
                violations.append(
                    f"{rule} — max_lines must be a positive integer"
                )
                continue
            if limit <= 0:
                violations.append(
                    f"{rule} — max_lines must be a positive integer"
                )
                continue
            actual = source_line_count(code)
            if actual > limit:
                violations.append(
                    f"max_lines:{limit} — file has {actual} lines "
                    f"(limit {limit})"
                )
    return violations


def _code_system_prompt(rules: list[str]) -> str:
    if not rules:
        return CODE_SYSTEM_PROMPT
    listed_rules = "\n".join(f"- {rule}" for rule in rules)
    return (
        f"{CODE_SYSTEM_PROMPT}\n\n"
        "Active script specifications are mandatory requirements. Satisfy all "
        "of them in the complete Python program:\n"
        f"{listed_rules}"
    )


def classify_request(prompt: str) -> tuple[bool, str]:
    """Choose code mode only for /code or explicit programming intent."""
    prompt = prompt.strip()
    forced = FORCE_CODE_RE.match(prompt)
    if forced:
        return True, prompt[forced.end():].strip()
    is_programming_request = bool(
        PROGRAMMING_KEYWORD_RE.search(prompt)
        and CODE_ACTION_RE.search(prompt)
    )
    return is_programming_request, prompt


def redact_sensitive_output(text: str) -> str:
    """Mask active secrets, recognizable API keys, and this workspace path."""
    secret_values = {
        value
        for name, value in os.environ.items()
        if SENSITIVE_ENV_NAME_RE.search(name) and len(value) >= 8
    }
    for value in sorted(secret_values, key=len, reverse=True):
        text = text.replace(value, "[redacted]")
    for pattern in API_KEY_PATTERNS:
        text = pattern.sub("[redacted]", text)

    workspace_path = str(Path(__file__).resolve().parent)
    if workspace_path:
        text = text.replace(workspace_path, "[workspace]")
    return text


def _first_sql_keyword(query: str) -> str:
    """Return the first SQL keyword after leading whitespace and comments."""
    position = 0
    while position < len(query):
        while position < len(query) and query[position].isspace():
            position += 1
        if query.startswith("--", position):
            newline = query.find("\n", position + 2)
            if newline == -1:
                return ""
            position = newline + 1
            continue
        if query.startswith("/*", position):
            end_comment = query.find("*/", position + 2)
            if end_comment == -1:
                return ""
            position = end_comment + 2
            continue
        break
    match = re.match(r"[A-Za-z]+", query[position:])
    return match.group(0).upper() if match else ""


def _has_top_level_limit(query: str) -> bool:
    """Check for a LIMIT keyword outside quoted strings and nested expressions."""
    position = 0
    depth = 0
    quote: str | None = None
    while position < len(query):
        character = query[position]
        following = query[position + 1] if position + 1 < len(query) else ""
        if quote:
            if character == quote:
                if following == quote and quote in {"'", '"', "`"}:
                    position += 2
                    continue
                quote = None
            elif character == "]" and quote == "[":
                quote = None
            position += 1
            continue
        if character in {"'", '"', "`"}:
            quote = character
            position += 1
            continue
        if character == "[":
            quote = "["
            position += 1
            continue
        if character == "-" and following == "-":
            newline = query.find("\n", position + 2)
            if newline == -1:
                return False
            position = newline + 1
            continue
        if character == "/" and following == "*":
            end_comment = query.find("*/", position + 2)
            if end_comment == -1:
                return False
            position = end_comment + 2
            continue
        if character == "(":
            depth += 1
        elif character == ")":
            depth = max(0, depth - 1)
        elif depth == 0 and character.isalpha():
            match = re.match(r"[A-Za-z]+", query[position:])
            if match and match.group(0).upper() == "LIMIT":
                before = query[position - 1] if position else ""
                after_index = position + len(match.group(0))
                after = query[after_index] if after_index < len(query) else ""
                if not (before.isalnum() or before == "_") and not (
                    after.isalnum() or after == "_"
                ):
                    return True
                position = after_index
                continue
        position += 1
    return False


def _resolve_database_target(filename: str) -> Path:
    """Resolve a SQLite database file without allowing workspace escape."""
    filename = filename.strip()
    if not filename or "\0" in filename:
        raise AssistantError("A valid workspace database filename is required.")

    workspace = Path(WORKSPACE_DIR).resolve()
    requested = Path(filename)
    candidate = requested if requested.is_absolute() else workspace / requested
    try:
        target = candidate.resolve(strict=True)
        target.relative_to(workspace)
    except (OSError, RuntimeError, ValueError):
        raise AssistantError(
            "Database files must exist and resolve inside the workspace."
        ) from None
    if not target.is_file():
        raise AssistantError("The database target is not a regular file.")
    return target


def _open_read_only_database(database_path: Path) -> sqlite3.Connection:
    """Open an existing database in SQLite read-only URI mode."""
    try:
        return sqlite3.connect(f"{database_path.as_uri()}?mode=ro", uri=True)
    except sqlite3.Error as error:
        raise AssistantError(f"Could not open the SQLite database: {error}") from None


def _display_database_tables(database_path: Path) -> None:
    try:
        with closing(_open_read_only_database(database_path)) as connection:
            tables = connection.execute(
                "SELECT name FROM sqlite_master "
                "WHERE type = 'table' AND name NOT LIKE 'sqlite_%' "
                "ORDER BY name"
            ).fetchall()
            table = Table(title="Database tables", show_lines=False, expand=True)
            table.add_column("Table")
            table.add_column("Columns")
            table.add_column("Rows", justify="right")
            for (name,) in tables:
                escaped_name = name.replace('"', '""')
                columns = connection.execute(
                    f'PRAGMA table_info("{escaped_name}")'
                ).fetchall()
                column_names = ", ".join(str(column[1]) for column in columns)
                quoted_name = '"' + escaped_name + '"'
                row_count = connection.execute(
                    f"SELECT COUNT(*) FROM {quoted_name}"
                ).fetchone()[0]
                table.add_row(
                    Text(redact_sensitive_output(str(name))),
                    Text(redact_sensitive_output(column_names)),
                    Text(redact_sensitive_output(str(row_count))),
                )
    except sqlite3.Error as error:
        raise AssistantError(f"Could not inspect the SQLite database: {error}") from None

    if not tables:
        CONSOLE.print("No user tables found.")
    else:
        CONSOLE.print(table)


def _display_database_query(database_path: Path, query: str) -> None:
    if _first_sql_keyword(query) not in {"SELECT", "WITH"}:
        raise AssistantError("Only read-only SELECT or WITH queries are allowed.")

    allowed_actions = {
        sqlite3.SQLITE_SELECT,
        sqlite3.SQLITE_READ,
        sqlite3.SQLITE_FUNCTION,
    }
    if hasattr(sqlite3, "SQLITE_RECURSIVE"):
        allowed_actions.add(sqlite3.SQLITE_RECURSIVE)

    try:
        with closing(_open_read_only_database(database_path)) as connection:
            connection.set_authorizer(
                lambda action, _arg1, _arg2, _database, _trigger:
                sqlite3.SQLITE_OK if action in allowed_actions
                else sqlite3.SQLITE_DENY
            )
            cursor = connection.execute(query)
            headers = [description[0] for description in cursor.description or ()]
            query_has_limit = _has_top_level_limit(query)
            rows = (
                cursor.fetchall()
                if query_has_limit
                else cursor.fetchmany(DEFAULT_DATABASE_ROW_LIMIT + 1)
            )
    except sqlite3.Error as error:
        raise AssistantError(f"Database query failed: {error}") from None

    truncated = (
        not query_has_limit
        and len(rows) > DEFAULT_DATABASE_ROW_LIMIT
    )
    if not query_has_limit:
        rows = rows[:DEFAULT_DATABASE_ROW_LIMIT]
    table = Table(title="Query results", show_lines=False, expand=True)
    for header in headers:
        table.add_column(Text(redact_sensitive_output(str(header))))
    for row in rows:
        table.add_row(*(
            Text(redact_sensitive_output(
                "NULL" if value is None
                else value.hex() if isinstance(value, bytes)
                else str(value)
            ))
            for value in row
        ))
    if headers:
        CONSOLE.print(table)
    if truncated:
        CONSOLE.print(
            f"Showing the first {DEFAULT_DATABASE_ROW_LIMIT} rows; "
            "add a LIMIT clause to choose a different result size."
        )


def _handle_db_command(arguments: str) -> None:
    """Inspect a workspace SQLite database or execute one read-only query."""
    arguments = arguments.strip()
    if not arguments or arguments.lower() == "tables":
        _display_database_tables(
            _resolve_database_target(DEFAULT_DATABASE_NAME)
        )
        return

    match = re.match(r"^(\S+)(?:\s+(.*))?$", arguments, re.DOTALL)
    assert match is not None
    first_argument, remainder = match.group(1), match.group(2) or ""
    is_database_filename = first_argument.lower().endswith(
        (".db", ".sqlite", ".sqlite3")
    )
    if is_database_filename:
        database_path = _resolve_database_target(first_argument)
        if not remainder.strip():
            raise AssistantError(
                "Usage: /db <file.db> tables or /db <file.db> <SELECT query>"
            )
        query_or_action = remainder.strip()
        if query_or_action.lower() == "tables":
            _display_database_tables(database_path)
        else:
            _display_database_query(database_path, query_or_action)
        return

    _display_database_query(
        _resolve_database_target(DEFAULT_DATABASE_NAME), arguments
    )


def _usage_count(usage: dict[str, Any], *keys: str) -> int | None:
    for key in keys:
        value = usage.get(key)
        if isinstance(value, int) and value >= 0:
            return value
    return None


def _is_traceback_repair_request(text: str) -> bool:
    lowered = text.lower()
    return "captured stderr / traceback:" in lowered or "traceback below" in lowered


def _chat_completions_endpoint(base_url: str) -> str:
    """Normalize an OpenAI-compatible base URL to its chat-completions route."""
    base_url = base_url.strip().rstrip("/")
    if base_url.endswith("/chat/completions"):
        return base_url
    if base_url.endswith("/v1"):
        return f"{base_url}/chat/completions"
    return f"{base_url}/v1/chat/completions"


def _ollama_is_reachable(base_url: str) -> bool:
    """Probe only the configured local Ollama endpoint with a short timeout."""
    probe_url = f"{base_url.rstrip('/')}/api/tags"
    try:
        with urllib.request.urlopen(probe_url, timeout=OLLAMA_PROBE_TIMEOUT_SECONDS):
            return True
    except urllib.error.HTTPError:
        # An HTTP response (even an unsupported route) proves the server is up.
        return True
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        return False


def _discover_providers(
    environment: dict[str, str] | None = None,
) -> tuple[dict[str, str], dict[str, dict[str, str]]]:
    """Return configured credentials and endpoint overrides in priority order."""
    environment = os.environ if environment is None else environment
    keys: dict[str, str] = {}
    configs: dict[str, dict[str, str]] = {}
    for provider in ("gemini", "groq", "openrouter"):
        config = PROVIDERS[provider]
        key = environment.get(config["key"], "").strip()
        if key:
            keys[provider] = key
            configs[provider] = dict(config)

    custom_base = environment.get("OPENAI_BASE_URL", "").strip()
    custom_key = environment.get("OPENAI_API_KEY", "").strip()
    if custom_base and (custom_key or custom_base):
        parsed = urllib.parse.urlsplit(custom_base)
        if parsed.scheme in {"http", "https"} and parsed.netloc:
            keys["openai"] = custom_key or "local"
            configs["openai"] = {
                **PROVIDERS["openai"],
                "endpoint": _chat_completions_endpoint(custom_base),
                "default_model": environment.get("OPENAI_MODEL", "").strip()
                or "local-model",
            }

    ollama_base = environment.get(
        "OLLAMA_BASE_URL", "http://localhost:11434"
    ).strip().rstrip("/")
    parsed_ollama = urllib.parse.urlsplit(ollama_base)
    if (
        parsed_ollama.scheme in {"http", "https"}
        and parsed_ollama.netloc
        and _ollama_is_reachable(ollama_base)
    ):
        keys["ollama"] = ""
        configs["ollama"] = {
            **PROVIDERS["ollama"],
            "endpoint": _chat_completions_endpoint(ollama_base),
            "default_model": environment.get("OLLAMA_MODEL", "").strip()
            or PROVIDERS["ollama"]["default_model"],
        }
    return keys, configs


class CodingAssistant:
    def __init__(self) -> None:
        self.keys, self.provider_configs = _discover_providers()
        self.messages: list[dict[str, str]] = []
        self.active_specs: list[str] = []
        self.provider = next(
            (name for name in PROVIDER_ORDER if name in self.provider_configs), ""
        )
        self.model = (
            self.provider_configs[self.provider]["default_model"]
            if self.provider else ""
        )
        self.total_input_tokens = 0
        self.total_output_tokens = 0
        self._last_request_is_code = False
        self.loaded_script_context: tuple[str, str] | None = None
        self.loaded_script_target: str | None = None
        self.loaded_script_snapshot: str | None = None
        self.previous_working_script_snapshot: str | None = None
        self.plan_baseline_snapshot: str | None = None
        self.plan_baseline_target: str | None = None
        self.latest_script_target: str | None = None
        self.current_allowed_domains = configured_allowed_domains("")

    @staticmethod
    def _estimated_tokens(messages: list[dict[str, str]]) -> int:
        return sum(max(1, len(message["content"]) // 4) for message in messages)

    @staticmethod
    def _completed_turn_count(messages: list[dict[str, str]]) -> int:
        return sum(
            1
            for index in range(len(messages) - 1)
            if messages[index]["role"] == "user"
            and messages[index + 1]["role"] == "assistant"
        )

    @staticmethod
    def _truncate_history_content(content: str) -> str:
        if len(content) <= MAX_HISTORY_CONTENT_CHARS:
            return content
        prefix_length = MAX_HISTORY_CONTENT_CHARS - len(HISTORY_TRUNCATION_MARKER)
        return content[:prefix_length] + HISTORY_TRUNCATION_MARKER

    def _prune_history(self) -> int:
        """Drop oldest completed pairs, keeping a pending user request intact."""
        removed = 0
        has_pending_request = bool(
            self.messages and self.messages[-1]["role"] == "user"
        )
        while self.messages:
            turns = self._completed_turn_count(self.messages)
            turns_with_pending = turns + int(has_pending_request)
            if (
                turns_with_pending <= MAX_CONTEXT_TURNS
                and self._estimated_tokens(self.messages) <= MAX_CONTEXT_TOKENS
            ):
                break
            if (
                len(self.messages) < 2
                or self.messages[0]["role"] != "user"
                or self.messages[1]["role"] != "assistant"
            ):
                break
            del self.messages[:2]
            removed += 1
        if removed:
            CONSOLE.print(
                f"[warning]Context window pruned {removed} older "
                f"turn{'s' if removed != 1 else ''}.[/warning]"
            )
        return removed

    def show_context(self) -> None:
        CONSOLE.print(
            "Conversation context\n"
            f"Retained completed turns: {self._completed_turn_count(self.messages)} "
            f"/ {MAX_CONTEXT_TURNS}\n"
            f"Estimated history tokens: {self._estimated_tokens(self.messages)} "
            f"/ {MAX_CONTEXT_TOKENS}"
        )

    def add_spec_rule(self, rule: str) -> None:
        normalized = normalize_spec_rule(rule)
        if normalized in self.active_specs:
            CONSOLE.print(f"[warning]Specification already active: {normalized}[/warning]")
            return
        self.active_specs.append(normalized)
        CONSOLE.print(f"[success]Added specification: {normalized}[/success]")

    def clear_spec_rules(self) -> None:
        count = len(self.active_specs)
        self.active_specs.clear()
        CONSOLE.print(
            f"[success]Cleared {count} active specification"
            f"{'' if count == 1 else 's'}.[/success]"
        )

    def show_specs(self) -> None:
        if not self.active_specs:
            CONSOLE.print("No active specifications. Add one with /spec <rule>.")
            return
        CONSOLE.print("Active script specifications:")
        for index, rule in enumerate(self.active_specs, start=1):
            CONSOLE.print(f"  {index}. {rule}")

    def ensure_configured(self) -> None:
        if not self.keys:
            raise AssistantError(
                "No provider is available. Configure GEMINI_API_KEY, GROQ_API_KEY, "
                "OPENROUTER_API_KEY, OPENAI_BASE_URL, or a reachable Ollama server."
            )

    def available_providers(self) -> list[str]:
        return [
            name for name in PROVIDER_ORDER if name in self.provider_configs
        ]

    def select_model(self, selection: str) -> None:
        selection = selection.strip()
        if not selection:
            self.show_models()
            return
        alias_parts = selection.split(maxsplit=1)
        alias = alias_parts[0].lower()
        if alias in {"gemini", "groq", "openrouter", "openai", "ollama", "qwen"}:
            provider = "openrouter" if alias == "qwen" else alias
            if provider not in self.provider_configs:
                if provider == "ollama":
                    raise AssistantError(
                        "Ollama is not reachable at OLLAMA_BASE_URL."
                    )
                raise AssistantError(
                    f"Provider {provider} is not configured or available."
                )
            model = (
                alias_parts[1].strip()
                if len(alias_parts) > 1 else
                self.provider_configs[provider]["default_model"]
            )
            if model.lower().startswith("qwen") and alias == "qwen":
                provider = "openrouter"
                if provider not in self.provider_configs:
                    raise AssistantError("OpenRouter is not configured.")
                if len(alias_parts) == 1:
                    model = self.provider_configs[provider]["default_model"]
            if provider in {"gemini", "openrouter"} and not _is_free_model(
                provider, model
            ):
                raise AssistantError(
                    "Only the configured free-tier models are enabled to prevent "
                    "accidental paid API usage."
                )
            self.provider, self.model = provider, model
            CONSOLE.print(f"Using [success]{provider}:{model}[/success]")
            return
        if ":" not in selection:
            raise AssistantError(
                "Use `/model gemini`, `/model groq`, `/model qwen`, "
                "`/model ollama [model_name]`, or `/model provider:model-id`."
            )
        provider, model = selection.split(":", 1)
        provider, model = provider.lower().strip(), model.strip()
        if provider not in PROVIDERS:
            raise AssistantError(f"Unknown provider: {provider}")
        if provider not in self.provider_configs:
            raise AssistantError(f"Provider {provider} is not configured or available.")
        if not model:
            raise AssistantError("A model ID is required.")
        if provider in {"gemini", "openrouter"} and not _is_free_model(provider, model):
            raise AssistantError(
                "Only the configured free-tier models are enabled to prevent "
                "accidental paid API usage."
            )
        self.provider, self.model = provider, model
        CONSOLE.print(f"Using [success]{provider}:{model}[/success]")

    def show_models(self) -> None:
        CONSOLE.print("\n[bold]Available model providers[/bold]")
        for provider in PROVIDER_ORDER:
            config = self.provider_configs.get(provider, PROVIDERS[provider])
            for model in (
                FREE_MODELS[provider]
                if provider in {"gemini", "openrouter"}
                else (config["default_model"],)
            ):
                current = (
                    " (active)"
                    if provider == self.provider and model == self.model else ""
                )
                key_status = (
                    "available" if provider in self.provider_configs
                    else (
                        "requires OPENAI_BASE_URL and optional OPENAI_API_KEY"
                        if provider == "openai" else
                        "requires a reachable Ollama server"
                        if provider == "ollama" else
                        f"requires {PROVIDERS[provider]['key']}"
                    )
                )
                CONSOLE.print(
                    f"  {provider}:{model} — "
                    f"{key_status}{current}"
                )
        CONSOLE.print(
            "Switch with [cyan]/model gemini[/cyan], [cyan]/model groq[/cyan], "
            "[cyan]/model qwen[/cyan], [cyan]/model ollama [model_name][/cyan], "
            "or [cyan]/model provider:model-id[/cyan].\n"
        )

    def _request(self, provider: str, model: str) -> Completion:
        config = self.provider_configs[provider]
        key = self.keys.get(provider, "")
        headers = {"Content-Type": "application/json"}
        if key and key != "local":
            headers["Authorization"] = f"Bearer {key}"
        if provider == "openrouter":
            headers["HTTP-Referer"] = "https://replit.com/"
            headers["X-Title"] = "Foundry-Code"
        payload = {
            "model": model,
            "messages": [{
                "role": "system",
                "content": (
                    _code_system_prompt(self.active_specs)
                    if self._last_request_is_code else SYSTEM_PROMPT
                ),
            }]
            + self.messages,
            "max_tokens": 4096,
            "temperature": 0.2 if self._last_request_is_code else 0.7,
        }

        request = urllib.request.Request(
            config["endpoint"],
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(
                request, timeout=REQUEST_TIMEOUT_SECONDS
            ) as response:
                data = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as error:
            body = error.read().decode("utf-8", errors="replace")
            if key:
                body = body.replace(key, "[redacted]")
            detail = body[:1200] or error.reason
            raise AssistantError(f"{provider} returned HTTP {error.code}: {detail}") from None
        except (urllib.error.URLError, TimeoutError, OSError) as error:
            raise AssistantError(f"{provider} request failed: {error}") from None
        except (json.JSONDecodeError, UnicodeDecodeError) as error:
            raise AssistantError(f"{provider} returned invalid JSON: {error}") from None

        try:
            usage = data.get("usage") or {}
            choice = data["choices"][0]
            text = choice["message"]["content"]
            if not isinstance(text, str):
                raise TypeError("message content was not text")
            input_tokens = _usage_count(usage, "prompt_tokens", "input_tokens")
            output_tokens = _usage_count(
                usage, "completion_tokens", "output_tokens"
            )
        except (KeyError, IndexError, TypeError, AttributeError) as error:
            raise AssistantError(f"{provider} returned an unexpected response: {error}") from None
        if not text:
            raise AssistantError(f"{provider} returned an empty response.")
        return Completion(text, provider, model, input_tokens, output_tokens)

    def complete(self, *, is_code: bool) -> Completion:
        self._last_request_is_code = is_code
        candidates: list[tuple[str, str]] = []
        if self.provider:
            candidates.append((self.provider, self.model))
            active_models = (
                FREE_MODELS[self.provider]
                if self.provider in {"gemini", "openrouter"}
                else (self.provider_configs[self.provider]["default_model"],)
            )
            candidates.extend(
                (self.provider, model)
                for model in active_models if model != self.model
            )
        for provider in PROVIDER_ORDER:
            if provider == self.provider or provider not in self.provider_configs:
                continue
            models = (
                FREE_MODELS[provider]
                if provider in {"gemini", "openrouter"}
                else (self.provider_configs[provider]["default_model"],)
            )
            candidates.extend((provider, model) for model in models)
        errors: list[str] = []
        tried: set[tuple[str, str]] = set()
        for provider, model in candidates:
            if provider not in self.provider_configs or (provider, model) in tried:
                continue
            tried.add((provider, model))
            try:
                self._prune_history()
                with CONSOLE.status(
                    f"Requesting response · {provider}:{model}",
                    spinner="dots",
                    spinner_style="dim cyan",
                ):
                    completion = self._request(provider, model)
                if provider != self.provider:
                    CONSOLE.print(
                        f"[warning]Fallback used {provider}:{model}[/warning]"
                    )
                elif model != self.model:
                    CONSOLE.print(f"[warning]Fallback model used: {model}[/warning]")
                self.provider, self.model = provider, model
                self._record_usage(completion)
                return completion
            except AssistantError as error:
                errors.append(f"{provider}:{model}: {error}")
        raise AssistantError(
            "All configured free-tier models failed:\n" + "\n".join(errors)
        )

    def _record_usage(self, completion: Completion) -> None:
        if completion.input_tokens is not None:
            self.total_input_tokens += completion.input_tokens
        if completion.output_tokens is not None:
            self.total_output_tokens += completion.output_tokens

        CONSOLE.print(
            format_usage_line(
                completion.input_tokens,
                completion.output_tokens,
                self.total_input_tokens,
                self.total_output_tokens,
            )
        )

    def respond(self, text: str, *, is_code: bool) -> Completion:
        if is_code and self.loaded_script_context:
            filename, source = self.loaded_script_context
            text = (
                f"{text}\n\n"
                f"Current working script loaded from {filename}:\n"
                f"```python\n{source}```"
            )
        self.messages.append({"role": "user", "content": text})
        try:
            completion = self.complete(is_code=is_code)
        except AssistantError:
            self.messages.pop()
            raise
        if is_code:
            self.loaded_script_context = None
        if _is_traceback_repair_request(text):
            self.messages[-1]["content"] = self._truncate_history_content(text)
        assistant_content = (
            self._truncate_history_content(completion.text)
            if is_code else completion.text
        )
        self.messages.append({"role": "assistant", "content": assistant_content})
        return completion

    def clear_context(self) -> None:
        self.messages.clear()
        CONSOLE.print(
            "[success]Conversation context cleared. Session usage totals are retained.[/success]"
        )


def _is_free_model(provider: str, model: str) -> bool:
    if provider == "gemini":
        return model == "gemini-3.5-flash-lite"
    if provider == "openrouter":
        return model.endswith(":free")
    return False


def _normalize_domain(value: str) -> str | None:
    value = value.strip().rstrip(".").lower()
    if not value or any(character in value for character in "/:@[]"):
        return None
    try:
        domain = value.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    labels = domain.split(".")
    if (
        len(domain) > 253
        or len(labels) < 2
        or any(
            not label
            or len(label) > 63
            or label.startswith("-")
            or label.endswith("-")
            or not all(character.isalnum() or character == "-" for character in label)
            for label in labels
        )
    ):
        return None
    return domain


def configured_allowed_domains(prompt: str) -> tuple[str, ...]:
    """Combine built-in/configured baseline domains with domains in the prompt."""
    configured_baseline = os.environ.get(BASELINE_DOMAINS_ENV, "")
    values = list(BASELINE_ALLOWED_DOMAINS)
    values.extend(configured_baseline.split(","))
    values.extend(match.group("host") for match in DOMAIN_MENTION_RE.finditer(prompt))
    domains = {
        normalized
        for value in values
        if (normalized := _normalize_domain(value)) is not None
    }
    return tuple(sorted(domains))


def _is_policy_block(stderr: str) -> bool:
    return bool(POLICY_BLOCK_RE.search(stderr))


def _normalize_policy_filename(filename: str) -> str:
    """Validate a policies.json script key or a /policy show target."""
    filename = filename.strip()
    if (
        not filename
        or filename == "default"
        or Path(filename).name != filename
        or "/" in filename
        or "\\" in filename
        or not filename.lower().endswith(".py")
        or filename in {".py", "main.py", "guard_runner.py"}
    ):
        raise AssistantError(
            "Policy keys must be workspace Python filenames, such as `report.py`."
        )
    return filename


def _validate_policy_rule(name: str, rule: Any) -> dict[str, Any]:
    if not isinstance(rule, dict):
        raise AssistantError(f"Policy `{name}` must be a JSON object.")
    unknown = set(rule) - {"domains", "write_paths", "allow_subprocess"}
    if unknown:
        raise AssistantError(
            f"Policy `{name}` has unsupported field(s): "
            + ", ".join(sorted(str(item) for item in unknown))
            + "."
        )
    domains = rule.get("domains")
    if not isinstance(domains, list) or any(
        not isinstance(value, str) or _normalize_domain(value) is None
        for value in domains
    ):
        raise AssistantError(
            f"Policy `{name}` needs `domains` as a list of valid domain names."
        )
    normalized_domains = sorted({
        _normalize_domain(value) for value in domains
    })

    write_paths = rule.get("write_paths")
    if write_paths is not None:
        if not isinstance(write_paths, list) or any(
            not isinstance(value, str) or not value.strip()
            or Path(value).is_absolute()
            or "\\" in value
            or any(part == ".." for part in value.split("/"))
            for value in write_paths
        ):
            raise AssistantError(
                f"Policy `{name}` needs `write_paths` as relative workspace "
                "paths or glob patterns."
            )
        write_paths = [value.strip() for value in write_paths]

    allow_subprocess = rule.get("allow_subprocess")
    if not isinstance(allow_subprocess, bool):
        raise AssistantError(
            f"Policy `{name}` needs `allow_subprocess` as true or false."
        )
    normalized = {
        "domains": normalized_domains,
        "allow_subprocess": allow_subprocess,
    }
    if write_paths is not None:
        normalized["write_paths"] = write_paths
    return normalized


def _load_tool_policies() -> dict[str, dict[str, Any]]:
    """Load and validate optional per-tool capability rules."""
    path = Path(WORKSPACE_DIR) / POLICIES_FILENAME
    if not path.exists() and not path.is_symlink():
        return {}
    if path.is_symlink() or not path.is_file():
        raise AssistantError("policies.json must be a regular workspace file.")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise AssistantError(f"Could not read policies.json: {error}") from None
    if not isinstance(raw, dict):
        raise AssistantError("policies.json must contain a JSON object.")
    policies: dict[str, dict[str, Any]] = {}
    for name, rule in raw.items():
        if not isinstance(name, str):
            raise AssistantError("Policy names in policies.json must be strings.")
        if name != "default":
            try:
                normalized_name = _normalize_policy_filename(name)
            except AssistantError as error:
                raise AssistantError(f"Invalid policy key `{name}`: {error}") from None
            if normalized_name != name:
                raise AssistantError(f"Policy filename `{name}` is not normalized.")
        policies[name] = _validate_policy_rule(name, rule)
    return policies


def _ensure_default_tool_policies() -> None:
    """Create and validate the least-privilege starter without replacing files."""
    path = Path(WORKSPACE_DIR) / POLICIES_FILENAME
    try:
        if path.is_symlink():
            raise AssistantError(
                "policies.json must be a regular workspace file, not a symbolic link."
            )
        if path.exists():
            if not path.is_file():
                raise AssistantError(
                    "policies.json must be a regular workspace file."
                )
            _load_tool_policies()
            return

        # Exclusive creation makes startup safe when multiple processes race.
        with path.open("x", encoding="utf-8") as destination:
            json.dump(DEFAULT_TOOL_POLICIES, destination, indent=2)
            destination.write("\n")
    except FileExistsError:
        # Another process won the race. Never replace its file; validate it.
        _load_tool_policies()
        return
    except AssistantError:
        raise
    except OSError as error:
        raise AssistantError(
            f"Could not create policies.json: {error}"
        ) from None
    _load_tool_policies()


def _literal_string(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _safe_proposed_write_path(value: str) -> str | None:
    value = value.strip()
    candidate = Path(value)
    if (
        not value or "\0" in value or candidate.is_absolute()
        or "\\" in value or ":" in value
        or any(part == ".." for part in value.split("/"))
    ):
        return None
    normalized = candidate.as_posix()
    if normalized in {"", "."}:
        return None
    if normalized in {
        "main.py", "guard_runner.py", "policies.json", "audit_ledger.jsonl",
        "audit_ledger.head", ".env",
    }:
        return None
    return normalized


def propose_passport(source_code: str) -> dict[str, Any]:
    """Infer conservative, literal capabilities from a Python script's AST."""
    try:
        tree = ast.parse(source_code)
    except SyntaxError as error:
        raise AssistantError(
            f"Cannot propose a passport for invalid Python: {error.msg}."
        ) from None

    domains: set[str] = set()
    write_paths: set[str] = set()
    allow_subprocess = False
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            imported = (
                [alias.name for alias in node.names]
                if isinstance(node, ast.Import) else [node.module or ""]
            )
            if any(name == "subprocess" or name.startswith("subprocess.")
                   for name in imported):
                allow_subprocess = True

        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            value = node.value.strip()
            url_matches = list(re.finditer(r"https?://[^\s'\"<>]+", value, re.I))
            for url_match in url_matches:
                try:
                    hostname = urllib.parse.urlsplit(url_match.group(0)).hostname
                except ValueError:
                    hostname = None
                domain = _normalize_domain(hostname or "")
                if domain:
                    domains.add(domain)
            if not url_matches and "/" not in value and "\\" not in value:
                match = DOMAIN_MENTION_RE.fullmatch(value)
                if match:
                    candidate = match.group("host")
                    suffix = candidate.rsplit(".", 1)[-1].lower()
                    if suffix not in {
                        "py", "txt", "csv", "tsv", "json", "jsonl", "yaml",
                        "yml", "toml", "ini", "cfg", "conf", "log", "md",
                        "rst", "html", "htm", "css", "js", "ts", "xml",
                        "sql", "db", "sqlite", "sqlite3", "bin", "dat",
                        "pdf", "png", "jpg", "jpeg", "gif", "zip", "gz",
                    }:
                        domain = _normalize_domain(candidate)
                        if domain:
                            domains.add(domain)

        if not isinstance(node, ast.Call):
            continue
        function = node.func
        name = (
            function.id if isinstance(function, ast.Name)
            else function.attr if isinstance(function, ast.Attribute) else ""
        )
        if name in {"run", "Popen", "call", "check_call", "check_output"}:
            if (
                isinstance(function, ast.Attribute)
                and isinstance(function.value, ast.Name)
                and function.value.id == "subprocess"
            ):
                allow_subprocess = True

        target: str | None = None
        mode: str | None = None
        if isinstance(function, ast.Name) and function.id == "open":
            if node.args:
                target = _literal_string(node.args[0])
            if len(node.args) > 1:
                mode = _literal_string(node.args[1])
            for keyword_node in node.keywords:
                if keyword_node.arg == "mode":
                    mode = _literal_string(keyword_node.value)
            if mode and any(flag in mode for flag in ("w", "a", "x", "+")):
                safe_path = _safe_proposed_write_path(target or "")
                if safe_path:
                    write_paths.add(safe_path)

        elif isinstance(function, ast.Attribute) and function.attr in {
            "write_text", "write_bytes",
        }:
            path_call = function.value
            if (
                isinstance(path_call, ast.Call)
                and isinstance(path_call.func, ast.Name)
                and path_call.func.id in {"Path", "PurePath", "PurePosixPath"}
                and path_call.args
            ):
                target = _literal_string(path_call.args[0])
            safe_path = _safe_proposed_write_path(target or "")
            if safe_path:
                write_paths.add(safe_path)

        elif (
            isinstance(function, ast.Attribute)
            and function.attr == "open"
            and isinstance(function.value, ast.Call)
            and isinstance(function.value.func, ast.Name)
            and function.value.func.id in {"Path", "PurePath", "PurePosixPath"}
            and function.value.args
        ):
            mode = "r"
            for keyword_node in node.keywords:
                if keyword_node.arg == "mode":
                    mode = _literal_string(keyword_node.value)
            if node.args:
                mode = _literal_string(node.args[0])
            if mode and any(flag in mode for flag in ("w", "a", "x", "+")):
                target = _literal_string(function.value.args[0])
                safe_path = _safe_proposed_write_path(target or "")
                if safe_path:
                    write_paths.add(safe_path)

    return {
        "domains": sorted(domains),
        "write_paths": sorted(write_paths),
        "allow_subprocess": allow_subprocess,
    }


def _save_passport(filename: str, passport: dict[str, Any]) -> dict[str, Any]:
    """Persist a validated named passport without replacing other policies."""
    filename = _normalize_policy_filename(filename)
    normalized = _validate_policy_rule(filename, passport)
    path = Path(WORKSPACE_DIR) / POLICIES_FILENAME
    policies = _load_tool_policies()
    policies[filename] = normalized
    try:
        path.write_text(
            json.dumps(policies, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    except OSError as error:
        raise AssistantError(f"Could not save passport for {filename}: {error}") from None
    return normalized


def _select_passport_for_run(
    filename: str,
    source_code: str,
    *,
    always_propose: bool = False,
) -> tuple[str, dict[str, Any]]:
    """Show an AST proposal and ask before granting a new named capability set."""
    policies = _load_tool_policies()
    exact_policy = policies.get(filename)
    if exact_policy is not None and not always_propose:
        return filename, exact_policy

    proposal = propose_passport(source_code)
    CONSOLE.print(Panel(
        json.dumps(proposal, indent=2),
        title=f"Proposed passport · {filename}",
        border_style="cyan",
    ))
    if Confirm.ask(
        f"Save this capability passport for {filename}?",
        default=False,
    ):
        return filename, _save_passport(filename, proposal)

    if exact_policy is not None:
        return filename, exact_policy
    fallback = policies.get("default") or {
        "domains": [], "write_paths": [], "allow_subprocess": False,
    }
    CONSOLE.print(
        "[warning]Proposal declined; the deny-by-default passport remains active."
        "[/warning]"
    )
    return "default", fallback


def _selected_tool_policy(
    filename: str, policies: dict[str, dict[str, Any]]
) -> tuple[str | None, dict[str, Any] | None]:
    """Return an exact filename policy, then optional default, if configured."""
    if filename in policies:
        return filename, policies[filename]
    if "default" in policies:
        return "default", policies["default"]
    return None, None


def _handle_policy_command(arguments: str) -> None:
    """Display configured tool passports or create a non-destructive starter."""
    try:
        parts = shlex.split(arguments)
    except ValueError as error:
        raise AssistantError(f"Could not parse /policy arguments: {error}") from None
    action = parts[0].lower() if parts else "list"
    if action == "init" and len(parts) == 1:
        path = Path(WORKSPACE_DIR) / POLICIES_FILENAME
        starter = {
            "default": {
                "domains": [],
                "write_paths": [],
                "allow_subprocess": False,
            }
        }
        try:
            with path.open("x", encoding="utf-8") as destination:
                json.dump(starter, destination, indent=2)
                destination.write("\n")
        except FileExistsError:
            raise AssistantError(
                "policies.json already exists; it was left unchanged."
            ) from None
        except OSError as error:
            raise AssistantError(f"Could not create policies.json: {error}") from None
        CONSOLE.print(
            "Created policies.json with a deny-by-default `default` passport. "
            "Map a filename or `default` to `domains`, optional `write_paths`, "
            "and `allow_subprocess` rules."
        )
        return
    if action not in {"list", "show"}:
        raise AssistantError(
            "Usage: /policy [list|show <filename.py>|init]"
        )

    policies = _load_tool_policies()
    if action == "show":
        if len(parts) != 2:
            raise AssistantError("Usage: /policy show <filename.py>")
        filename = _normalize_policy_filename(parts[1])
        profile_name, profile = _selected_tool_policy(filename, policies)
        if profile is None:
            CONSOLE.print(
                f"{filename}: no passport configured; existing /tool defaults apply."
            )
            return
        CONSOLE.print(f"Passport for {filename}: {profile_name}")
        _display_policy_rule(profile)
        return
    if parts and len(parts) != 1:
        raise AssistantError("Usage: /policy [list|show <filename.py>|init]")

    if not policies:
        CONSOLE.print(
            "No passports configured. Existing /tool defaults apply. "
            "Use /policy init to create a deny-by-default starter."
        )
        return
    table = Table(title="Tool security passports", show_lines=False, expand=True)
    table.add_column("Tool")
    table.add_column("Domains")
    table.add_column("Write paths")
    table.add_column("Subprocess")
    for name, profile in sorted(policies.items()):
        table.add_row(
            name,
            ", ".join(profile["domains"]) or "none",
            ", ".join(profile.get("write_paths", ["workspace writes"])) or "none",
            "allowed" if profile["allow_subprocess"] else "blocked",
        )
    CONSOLE.print(table)


def _display_policy_rule(profile: dict[str, Any]) -> None:
    CONSOLE.print(f"Domains: {', '.join(profile['domains']) or 'none'}")
    if "write_paths" in profile:
        CONSOLE.print(
            "Write paths: " + (", ".join(profile["write_paths"]) or "none")
        )
    else:
        CONSOLE.print("Write paths: normal workspace writes")
    CONSOLE.print(
        "Subprocesses: "
        + ("allowed" if profile["allow_subprocess"] else "blocked")
    )


def _canonical_audit_json(entry: dict[str, Any]) -> str:
    """Serialize an audit record deterministically for hashing and storage."""
    return json.dumps(
        entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )


def _append_audit_entry(
    event: str,
    script: str,
    script_sha256: str | None,
    exit_code: int | None = None,
    policy_profile: str | None = None,
) -> dict[str, Any]:
    """Append one canonical, hash-chained event to the workspace ledger."""
    ledger = AUDIT_LEDGER_PATH
    if ledger.is_symlink() or AUDIT_HEAD_PATH.is_symlink():
        raise AssistantError("Audit ledger files cannot be symbolic links.")
    existing = verify_audit_ledger()
    if not existing["valid"]:
        raise AssistantError(
            f"Cannot append to the audit ledger: line {existing['line']} "
            f"{existing['error']}."
        )
    previous_hash = AUDIT_GENESIS_HASH
    if existing["entries"]:
        previous_hash = existing["entries"][-1]["entry_hash"]

    entry: dict[str, Any] = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "event": event,
        "script": script,
        "script_sha256": script_sha256,
        "exit_code": exit_code,
        "prev_hash": previous_hash,
    }
    if event == "tool_execution":
        entry["policy_profile"] = policy_profile or "none"
    entry["entry_hash"] = hashlib.sha256(
        _canonical_audit_json(entry).encode("utf-8")
    ).hexdigest()
    try:
        with ledger.open("a", encoding="utf-8") as destination:
            destination.write(_canonical_audit_json(entry) + "\n")
        AUDIT_HEAD_PATH.write_text(
            f"{len(existing['entries']) + 1} {entry['entry_hash']}\n",
            encoding="ascii",
        )
    except OSError as error:
        raise AssistantError(f"Could not write the audit ledger: {error}") from None
    return entry


def verify_audit_ledger() -> dict[str, Any]:
    """Verify every ledger record, reporting the first malformed/tampered line."""
    entries: list[dict[str, Any]] = []
    if AUDIT_LEDGER_PATH.is_symlink() or AUDIT_HEAD_PATH.is_symlink():
        return {
            "valid": False, "entries": entries, "line": 1,
            "error": "audit ledger files cannot be symbolic links",
        }
    if not AUDIT_LEDGER_PATH.exists():
        if AUDIT_HEAD_PATH.exists():
            return {
                "valid": False, "entries": entries, "line": 1,
                "error": "ledger is missing but its saved chain head remains",
            }
        return {"valid": True, "entries": entries, "line": None, "error": None}
    previous_hash = AUDIT_GENESIS_HASH
    try:
        with AUDIT_LEDGER_PATH.open("r", encoding="utf-8") as source:
            for line_number, line in enumerate(source, start=1):
                try:
                    entry = json.loads(line)
                except (json.JSONDecodeError, TypeError):
                    return {
                        "valid": False, "entries": entries, "line": line_number,
                        "error": "malformed JSON",
                    }
                if not isinstance(entry, dict):
                    return {
                        "valid": False, "entries": entries, "line": line_number,
                        "error": "record is not a JSON object",
                    }
                required = {
                    "timestamp_utc", "event", "script", "script_sha256",
                    "exit_code", "prev_hash", "entry_hash",
                }
                if not required.issubset(entry):
                    return {
                        "valid": False, "entries": entries, "line": line_number,
                        "error": "record is missing required fields",
                    }
                if entry["prev_hash"] != previous_hash:
                    return {
                        "valid": False, "entries": entries, "line": line_number,
                        "error": "previous hash does not match",
                    }
                claimed_hash = entry.get("entry_hash")
                hash_payload = {key: value for key, value in entry.items()
                                if key != "entry_hash"}
                actual_hash = hashlib.sha256(
                    _canonical_audit_json(hash_payload).encode("utf-8")
                ).hexdigest()
                if not isinstance(claimed_hash, str) or claimed_hash != actual_hash:
                    return {
                        "valid": False, "entries": entries, "line": line_number,
                        "error": "entry hash does not match",
                    }
                entries.append(entry)
                previous_hash = claimed_hash
    except (OSError, UnicodeError) as error:
        return {
            "valid": False, "entries": entries, "line": len(entries) + 1,
            "error": f"could not read ledger: {error}",
        }
    if entries or AUDIT_HEAD_PATH.exists():
        try:
            head = AUDIT_HEAD_PATH.read_text(encoding="ascii").split()
        except (OSError, UnicodeError):
            head = []
        expected_head = (
            str(len(entries)),
            entries[-1]["entry_hash"] if entries else AUDIT_GENESIS_HASH,
        )
        if tuple(head) != expected_head:
            return {
                "valid": False, "entries": entries, "line": len(entries) + 1,
                "error": "saved chain head does not match the ledger length and hash",
            }
    return {"valid": True, "entries": entries, "line": None, "error": None}


def _script_sha256(script: Path) -> str | None:
    try:
        return hashlib.sha256(script.read_bytes()).hexdigest()
    except OSError:
        return None


def _audit_display_name(script: Path) -> str:
    try:
        return script.resolve().relative_to(Path(WORKSPACE_DIR).resolve()).as_posix()
    except (OSError, RuntimeError, ValueError):
        return script.name


def _handle_audit_command() -> None:
    result = verify_audit_ledger()
    entries = result["entries"]
    if result["valid"]:
        CONSOLE.print(
            f"[success]CHAIN VERIFIED[/success] · {len(entries)} total record(s)"
        )
    else:
        CONSOLE.print(
            f"[error]CHAIN INVALID at line {result['line']}: "
            f"{result['error']}[/error]"
        )
    recent = entries[-10:]
    if not recent:
        CONSOLE.print("No audit records yet.")
        return
    table = Table(title="Recent audit records", show_lines=False, expand=True)
    table.add_column("UTC")
    table.add_column("Event")
    table.add_column("Script")
    table.add_column("SHA-256")
    table.add_column("Exit", justify="right")
    for entry in recent:
        table.add_row(
            str(entry["timestamp_utc"]),
            str(entry["event"]),
            redact_sensitive_output(str(entry["script"])),
            str(entry["script_sha256"] or "unavailable")[:16],
            "" if entry["exit_code"] is None else str(entry["exit_code"]),
        )
    CONSOLE.print(table)


def _assistant_allowed_domains(assistant: Any) -> tuple[str, ...]:
    domains = getattr(assistant, "current_allowed_domains", None)
    if isinstance(domains, (tuple, list, set, frozenset)):
        return tuple(sorted(str(domain) for domain in domains))
    return configured_allowed_domains("")


def _save_code(code: str) -> None:
    try:
        SCRIPT_PATH.write_text(code, encoding="utf-8")
    except OSError as error:
        raise AssistantError(f"Could not save {SCRIPT_PATH.name}: {error}") from None


def _line_diff_counts(before: str, after: str) -> tuple[int, int]:
    matcher = difflib.SequenceMatcher(
        a=before.splitlines(), b=after.splitlines(), autojunk=False
    )
    added = removed = 0
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag in {"replace", "delete"}:
            removed += i2 - i1
        if tag in {"replace", "insert"}:
            added += j2 - j1
    return added, removed


def _render_unified_diff(
    before: str, after: str, from_name: str, to_name: str
) -> tuple[str, int, int]:
    """Build a unified diff and line counts for two Python text snapshots."""
    added, removed = _line_diff_counts(before, after)
    lines = difflib.unified_diff(
        before.splitlines(keepends=True),
        after.splitlines(keepends=True),
        fromfile=from_name,
        tofile=to_name,
    )
    return "".join(lines), added, removed


def _show_unified_diff(
    before: str, after: str, from_name: str, to_name: str,
    *, compact: bool = False,
) -> None:
    diff, added, removed = _render_unified_diff(
        before, after, from_name, to_name
    )
    summary = f"+{added:,} lines · −{removed:,} lines"
    if compact:
        CONSOLE.print(f"Changes: {summary}")
        return
    if not diff:
        CONSOLE.print(f"No changes · {summary}")
        return

    if CONSOLE.is_terminal and CONSOLE.color_system:
        rendered = Text()
        for line in diff.splitlines():
            if line.startswith("+++") or line.startswith("---"):
                rendered.append(line + "\n")
            elif line.startswith("+"):
                rendered.append(line + "\n", style="green")
            elif line.startswith("-"):
                rendered.append(line + "\n", style="red")
            elif line.startswith("@@"):
                rendered.append(line + "\n", style="cyan")
            else:
                rendered.append(line + "\n")
        CONSOLE.print(rendered)
    else:
        CONSOLE.print(diff, end="" if diff.endswith("\n") else "\n")
    CONSOLE.print(f"Added {added:,} lines · removed {removed:,} lines")


def _resolve_save_target(filename: str) -> Path:
    filename = filename.strip()
    if not filename:
        raise AssistantError("Usage: /save <filename>")
    if "\0" in filename:
        raise AssistantError("The filename contains an invalid null character.")
    if ".." in Path(filename).parts:
        raise AssistantError("Path traversal using `..` is not allowed.")

    workspace = os.path.abspath(WORKSPACE_DIR)
    protected_names = (
        "main.py", "pyproject.toml", ".replit",
        "audit_ledger.jsonl", "audit_ledger.head",
    )
    protected_paths = {
        os.path.abspath(os.path.join(workspace, name))
        for name in protected_names
    }
    protected_real_paths = {os.path.realpath(path) for path in protected_paths}
    original_target = os.path.abspath(
        filename if os.path.isabs(filename) else os.path.join(workspace, filename)
    )
    if (
        original_target in protected_paths
        or os.path.realpath(original_target) in protected_real_paths
    ):
        raise AssistantError(
            f"Refusing to overwrite a protected CLI file: "
            f"{os.path.basename(original_target)}."
        )

    if not os.path.splitext(os.path.basename(filename))[1]:
        filename += ".py"

    target = os.path.abspath(
        filename if os.path.isabs(filename) else os.path.join(workspace, filename)
    )
    try:
        if os.path.commonpath((workspace, target)) != workspace:
            raise AssistantError("Save targets must stay inside the workspace.")
    except ValueError:
        raise AssistantError("Save targets must stay inside the workspace.") from None

    # realpath also blocks an in-workspace symlink that points outside the project.
    real_workspace = os.path.realpath(workspace)
    real_target = os.path.realpath(target)
    try:
        if os.path.commonpath((real_workspace, real_target)) != real_workspace:
            raise AssistantError("Save targets must resolve inside the workspace.")
    except ValueError:
        raise AssistantError("Save targets must resolve inside the workspace.") from None

    if target in protected_paths or real_target in protected_real_paths:
        raise AssistantError(
            f"Refusing to overwrite a protected CLI file: "
            f"{os.path.basename(target)}."
        )

    return Path(target)


def _resolve_load_target(filename: str) -> Path:
    filename = filename.strip()
    if not filename:
        raise AssistantError("Usage: /load <filename>")
    if "\0" in filename:
        raise AssistantError("The filename contains an invalid null character.")
    if ".." in Path(filename).parts:
        raise AssistantError("Path traversal using `..` is not allowed.")

    workspace = os.path.abspath(WORKSPACE_DIR)

    def resolve_candidate(value: str) -> Path:
        target = os.path.abspath(
            value if os.path.isabs(value) else os.path.join(workspace, value)
        )
        try:
            if os.path.commonpath((workspace, target)) != workspace:
                raise AssistantError("Load targets must stay inside the workspace.")
        except ValueError:
            raise AssistantError("Load targets must stay inside the workspace.") from None

        real_workspace = os.path.realpath(workspace)
        real_target = os.path.realpath(target)
        try:
            if os.path.commonpath((real_workspace, real_target)) != real_workspace:
                raise AssistantError("Load targets must resolve inside the workspace.")
        except ValueError:
            raise AssistantError(
                "Load targets must resolve inside the workspace."
            ) from None
        return Path(target)

    exact_target = resolve_candidate(filename)
    if exact_target.exists():
        target = exact_target
    else:
        fallback_name = (
            filename if filename.lower().endswith(".py") else f"{filename}.py"
        )
        target = resolve_candidate(fallback_name)
        if not target.exists():
            raise AssistantError(
                f"Could not find {os.path.relpath(exact_target, workspace)} "
                "or its `.py` version."
            )

    if target.suffix.lower() != ".py":
        raise AssistantError("Only Python files can be loaded.")
    if target.is_dir():
        raise AssistantError("The load target is a directory, not a file.")
    if not target.is_file():
        raise AssistantError("The load target is not a regular file.")
    return target


def _resolve_tool_target(filename: str) -> Path:
    """Resolve an existing Python script strictly inside the workspace."""
    filename = filename.strip()
    if not filename:
        raise AssistantError("Usage: /tool <filename.py> [args...]")
    if "\0" in filename:
        raise AssistantError("The filename contains an invalid null character.")
    if ".." in Path(filename).parts:
        raise AssistantError("Path traversal using `..` is not allowed.")

    workspace = Path(WORKSPACE_DIR).resolve()
    requested = Path(filename)
    candidate = requested if requested.is_absolute() else workspace / requested
    candidates = [candidate]
    if not candidate.exists() and candidate.suffix.lower() != ".py":
        candidates.append(Path(f"{candidate}.py"))

    target: Path | None = None
    for possible in candidates:
        try:
            resolved = possible.resolve(strict=True)
            resolved.relative_to(workspace)
        except (OSError, RuntimeError, ValueError):
            continue
        target = resolved
        break
    if target is None:
        raise AssistantError(
            "Tool scripts must exist and resolve inside the workspace."
        )
    if not target.is_file():
        raise AssistantError("The tool target is not a regular file.")
    if target.suffix.lower() != ".py":
        raise AssistantError("Only Python files can be run with /tool.")

    protected = {
        (workspace / "main.py").resolve(),
        (workspace / "guard_runner.py").resolve(),
    }
    if target in protected:
        raise AssistantError("Refusing to run a protected CLI file.")
    return target


def _load_script(assistant: CodingAssistant, filename: str) -> None:
    target = _resolve_load_target(filename)
    try:
        contents = target.read_bytes()
        source = contents.decode("utf-8")
    except UnicodeDecodeError:
        raise AssistantError("The load target is not valid UTF-8 Python text.") from None
    except OSError as error:
        raise AssistantError(f"Could not read the load target: {error}") from None

    if len(source) > MAX_LOAD_CHARS:
        raise AssistantError(
            f"Warning: the file contains {len(source):,} characters, exceeding the "
            f"{MAX_LOAD_CHARS:,}-character load limit. Nothing was loaded."
        )

    _show_token_guard_warnings(source)
    try:
        SCRIPT_PATH.write_bytes(contents)
    except OSError as error:
        raise AssistantError(
            f"Could not hydrate {SCRIPT_PATH.name}: {error}"
        ) from None

    relative_name = os.path.relpath(target, WORKSPACE_DIR)
    assistant.loaded_script_context = (relative_name, source)
    assistant.loaded_script_target = relative_name
    assistant.loaded_script_snapshot = source
    assistant.latest_script_target = relative_name
    CONSOLE.print(Panel(
        Text(
            f"Loaded {relative_name}\n"
            f"{len(source.splitlines()):,} lines · {len(contents):,} bytes"
        ),
        title="Workspace script loaded",
        border_style="green",
    ))


def _save_working_script(
    filename: str, assistant: CodingAssistant | None = None
) -> None:
    try:
        contents = SCRIPT_PATH.read_bytes()
    except OSError as error:
        raise AssistantError(
            f"Could not read {SCRIPT_PATH.name}: {error}"
        ) from None
    if not contents:
        raise AssistantError(
            f"{SCRIPT_PATH.name} is empty. Generate working code before saving it."
        )
    _show_token_guard_warnings(contents.decode("utf-8", errors="replace"))

    target = _resolve_save_target(filename)
    if not target.parent.is_dir():
        raise AssistantError(
            f"Target directory does not exist: "
            f"{os.path.relpath(target.parent, WORKSPACE_DIR)}"
        )
    if target.is_dir():
        raise AssistantError("The save target is a directory, not a file.")
    if target.exists() and not target.is_file():
        raise AssistantError("The save target is not a regular file.")

    relative_name = os.path.relpath(target, WORKSPACE_DIR)
    confirmed_overwrite = target.exists()
    if confirmed_overwrite:
        if not Confirm.ask(f"Overwrite {relative_name}?", default=False):
            CONSOLE.print(Panel(
                Text(f"Kept the existing file unchanged: {relative_name}"),
                title="Save cancelled",
                border_style="warning",
            ))
            return

    backup_path: Path | None = None
    try:
        if target.exists():
            previous_contents = target.read_bytes()
            backup_path = Path(f"{target}.bak")
            real_workspace = os.path.realpath(WORKSPACE_DIR)
            real_backup = os.path.realpath(backup_path)
            try:
                if (
                    os.path.commonpath((real_workspace, real_backup))
                    != real_workspace
                ):
                    raise AssistantError(
                        "The backup path must resolve inside the workspace."
                    )
            except ValueError:
                raise AssistantError(
                    "The backup path must resolve inside the workspace."
                ) from None
            if backup_path.is_symlink():
                raise AssistantError("The backup path cannot be a symbolic link.")
            if backup_path.exists() and not backup_path.is_file():
                raise AssistantError("The backup path is not a regular file.")
            backup_path.write_bytes(previous_contents)
            target.write_bytes(contents)
        else:
            # Exclusive creation prevents silently replacing a file created
            # between the existence check and the copy.
            with target.open("xb") as destination:
                destination.write(contents)
    except FileExistsError:
        raise AssistantError(
            f"{relative_name} was created while saving. Run /save again to "
            "review and confirm the overwrite."
        ) from None
    except OSError as error:
        raise AssistantError(f"Could not save {relative_name}: {error}") from None

    if assistant is not None:
        assistant.latest_script_target = relative_name

    if confirmed_overwrite:
        _append_audit_entry(
            "confirmed_save_overwrite",
            relative_name,
            hashlib.sha256(contents).hexdigest(),
        )

    line_count = len(contents.splitlines())
    backup_line = (
        f"\nPrevious contents backed up to "
        f"{os.path.relpath(backup_path, WORKSPACE_DIR)}"
        if backup_path is not None else ""
    )
    CONSOLE.print(Panel(
        Text(
            f"Saved {relative_name}\n"
            f"{len(contents):,} bytes · {line_count:,} lines"
            f"{backup_line}"
        ),
        title="Project file saved",
        border_style="green",
    ))


PROTECTED_ROLLBACK_TARGETS = {
    "main.py",
    "guard_runner.py",
    "policies.json",
    "audit_ledger.jsonl",
    "audit_ledger.head",
}


def _resolve_workspace_file(
    filename: str, *, add_python_suffix: bool = False
) -> Path:
    """Resolve an existing comparison target inside the workspace."""
    value = filename.strip()
    if not value or "\0" in value:
        raise AssistantError("A valid workspace filename is required.")
    workspace = Path(WORKSPACE_DIR).resolve()
    requested = Path(value)
    if ".." in requested.parts:
        raise AssistantError("Path traversal using `..` is not allowed.")
    candidate = requested if requested.is_absolute() else workspace / requested
    try:
        candidate.absolute().relative_to(workspace)
    except ValueError:
        raise AssistantError("Targets must stay inside the workspace.") from None

    def reject_symlink_components(path: Path) -> None:
        try:
            relative_parts = path.absolute().relative_to(workspace).parts
        except ValueError:
            raise AssistantError("Targets must stay inside the workspace.") from None
        current = workspace
        for part in relative_parts:
            current = current / part
            if current.is_symlink():
                raise AssistantError(
                    "Symbolic links are not allowed for this command."
                )

    reject_symlink_components(candidate)
    candidates = [candidate]
    if (
        add_python_suffix
        and not candidate.exists()
        and candidate.suffix.lower() != ".py"
    ):
        candidates.append(Path(f"{candidate}.py"))

    target: Path | None = None
    for possible in candidates:
        try:
            resolved = possible.resolve(strict=True)
            resolved.relative_to(workspace)
        except (OSError, RuntimeError, ValueError):
            continue
        target = resolved
        break
    if target is None:
        raise AssistantError("The file must exist and resolve inside the workspace.")

    if not target.is_file():
        raise AssistantError("The workspace target is not a regular file.")
    return target


def _handle_diff_command(assistant: CodingAssistant, filename: str = "") -> None:
    """Compare the working script to a workspace target or retained snapshot."""
    try:
        current = SCRIPT_PATH.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        raise AssistantError(f"{SCRIPT_PATH.name} is not valid UTF-8 text.") from None
    except OSError as error:
        raise AssistantError(f"Could not read {SCRIPT_PATH.name}: {error}") from None

    if filename.strip():
        target = _resolve_workspace_file(filename)
        try:
            baseline = target.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            raise AssistantError("The comparison target is not valid UTF-8 text.") from None
        except OSError as error:
            raise AssistantError(f"Could not read the comparison target: {error}") from None
        label = os.path.relpath(target, WORKSPACE_DIR)
        if target.suffix.lower() == ".py":
            _show_token_guard_warnings(baseline)
    elif assistant.plan_baseline_snapshot is not None:
        baseline = assistant.plan_baseline_snapshot
        label = assistant.plan_baseline_target or "pre-plan script"
        _show_token_guard_warnings(baseline)
    elif assistant.loaded_script_snapshot is not None:
        baseline = assistant.loaded_script_snapshot
        label = assistant.loaded_script_target or "loaded script"
        _show_token_guard_warnings(baseline)
    elif assistant.previous_working_script_snapshot is not None:
        baseline = assistant.previous_working_script_snapshot
        label = "previous workspace script"
        _show_token_guard_warnings(baseline)
    else:
        raise AssistantError(
            "No saved comparison snapshot is available. Use /diff <filename>."
        )
    _show_token_guard_warnings(current)
    _show_unified_diff(baseline, current, label, SCRIPT_PATH.name)


def _handle_undo_command(assistant: CodingAssistant, filename: str = "") -> None:
    """Restore a workspace file from its sibling .bak and audit the restore."""
    selected = filename.strip() or assistant.latest_script_target
    if not selected:
        raise AssistantError("Usage: /undo [filename]; no saved or loaded target is known.")
    target = _resolve_workspace_file(selected, add_python_suffix=True)
    relative_name = os.path.relpath(target, WORKSPACE_DIR)
    protected = relative_name in PROTECTED_ROLLBACK_TARGETS
    for protected_name in PROTECTED_ROLLBACK_TARGETS:
        protected_path = Path(WORKSPACE_DIR) / protected_name
        try:
            if protected_path.exists() and target.samefile(protected_path):
                protected = True
                break
        except OSError:
            continue
    if protected:
        raise AssistantError(f"Refusing to restore protected file {target.name}.")

    backup_path = Path(f"{target}.bak")
    try:
        backup = _resolve_workspace_file(
            os.path.relpath(backup_path, WORKSPACE_DIR)
        )
        contents = backup.read_bytes()
    except AssistantError:
        raise AssistantError(
            f"No safe sibling backup exists for {relative_name}."
        ) from None
    except OSError as error:
        raise AssistantError(f"Could not read the backup for {relative_name}: {error}") from None

    restored_source = contents.decode("utf-8", errors="replace")
    ledger_state = verify_audit_ledger()
    if not ledger_state["valid"]:
        raise AssistantError(
            f"Cannot restore while the audit ledger is invalid: "
            f"line {ledger_state['line']} {ledger_state['error']}."
        )

    try:
        target.write_bytes(contents)
    except OSError as error:
        raise AssistantError(f"Could not restore {relative_name}: {error}") from None

    digest = hashlib.sha256(contents).hexdigest()
    _append_audit_entry("rollback_restore", relative_name, digest)
    active_target = assistant.loaded_script_target
    if active_target == relative_name or (
        active_target is not None
        and Path(active_target).name == target.name
        and Path(active_target).parent == Path(relative_name).parent
    ):
        try:
            SCRIPT_PATH.write_bytes(contents)
        except OSError as error:
            raise AssistantError(
                f"Restored {relative_name}, but could not hydrate "
                f"{SCRIPT_PATH.name}: {error}"
            ) from None
        assistant.loaded_script_snapshot = restored_source
        assistant.loaded_script_context = (relative_name, restored_source)

    assistant.latest_script_target = relative_name
    CONSOLE.print(Panel(
        Text(
            f"Restored {relative_name} from {os.path.relpath(backup, WORKSPACE_DIR)}\n"
            f"{len(contents.splitlines()):,} lines · {len(contents):,} bytes"
        ),
        title="Workspace file restored",
        border_style="green",
    ))


def _show_code(code: str) -> None:
    CONSOLE.print(Panel(
        Syntax(code, "python", line_numbers=True, word_wrap=True),
        title=f"Saved {SCRIPT_PATH.name}",
        border_style="green",
    ))


def _ask_for_user_fix(assistant: CodingAssistant, current_code: str) -> str | None:
    change = Prompt.ask("Describe the change (or press Enter to cancel)").strip()
    if not change:
        return None
    assistant.current_allowed_domains = tuple(sorted(
        set(_assistant_allowed_domains(assistant))
        | set(configured_allowed_domains(change))
    ))
    request = (
        "Return a complete corrected Python file in exactly one ```python code "
        "block. Do not include prose. Apply this requested change:\n"
        f"{change}\n\nCurrent file:\n```python\n{current_code}```"
    )
    completion = assistant.respond(request, is_code=True)
    return extract_code(completion.text)


def _request_error_fix(
    assistant: CodingAssistant, current_code: str, stderr: str
) -> str:
    stderr = redact_sensitive_output(stderr)
    request = (
        "The user ran the current Python script and it failed. Return a complete "
        "corrected Python file in exactly one ```python code block, with no prose. "
        "Use the traceback below to diagnose and fix the failure. Preserve the "
        "intended behavior.\n\n"
        f"Current file:\n```python\n{current_code}```\n\n"
        f"Captured stderr / traceback:\n```text\n{stderr[-12000:]}\n```"
    )
    completion = assistant.respond(request, is_code=True)
    return extract_code(completion.text)


def _request_spec_fix(
    assistant: CodingAssistant, current_code: str, violations: list[str]
) -> str:
    request = (
        "The candidate Python file failed deterministic validation. Return one "
        "complete corrected Python file inside exactly one ```python code block, "
        "with no prose. Fix every listed violation and preserve the program's "
        "intended behavior.\n\n"
        "Validation failures:\n"
        + "\n".join(f"- {violation}" for violation in violations)
        + f"\n\nCurrent candidate:\n```python\n{current_code}```"
    )
    completion = assistant.respond(request, is_code=True)
    return extract_code(completion.text)


def _verify_script_contract(code: str, rules: list[str]) -> list[str]:
    """Run deterministic specification checks with a quiet progress indicator."""
    with CONSOLE.status(
        "Verifying script contract…",
        spinner="dots",
        spinner_style="dim cyan",
    ):
        return validate_script_specs(code, rules)


def _ensure_spec_compliance(
    assistant: CodingAssistant, code: str
) -> str | None:
    """Validate and, within a fixed cap, repair a candidate before it is saved."""
    _append_audit_entry(
        "code_candidate",
        SCRIPT_PATH.name,
        hashlib.sha256(code.encode("utf-8")).hexdigest(),
    )
    _show_token_guard_warnings(code)
    rules = getattr(assistant, "active_specs", [])
    if not isinstance(rules, list):
        rules = []
    violations = _verify_script_contract(code, rules)
    repair_attempts = 0
    while violations:
        _append_audit_entry(
            "failed_spec_validation",
            SCRIPT_PATH.name,
            hashlib.sha256(code.encode("utf-8")).hexdigest(),
        )
        CONSOLE.print(Panel(
            "\n".join(violations),
            title="SPEC VIOLATION",
            border_style="error",
        ))
        if repair_attempts >= MAX_SPEC_REPAIRS:
            CONSOLE.print(
                "[warning]Automatic specification repair limit reached "
                f"({MAX_SPEC_REPAIRS} attempts). The non-compliant candidate "
                "was not saved or made available to Run.[/warning]"
            )
            return None
        repair_attempts += 1
        CONSOLE.print(
            f"Requesting specification repair "
            f"({repair_attempts}/{MAX_SPEC_REPAIRS})…"
        )
        code = _request_spec_fix(assistant, code, violations)
        _append_audit_entry(
            "code_candidate",
            SCRIPT_PATH.name,
            hashlib.sha256(code.encode("utf-8")).hexdigest(),
        )
        _show_token_guard_warnings(code)
        violations = _verify_script_contract(code, rules)
    return code


def _parse_plan_steps(response: str) -> list[str]:
    """Parse a strict JSON array containing two to four usable steps."""
    try:
        decoded = json.loads(response)
    except json.JSONDecodeError:
        raise AssistantError(
            "The model returned an invalid plan. Expected a JSON array of "
            "2–4 concrete steps."
        ) from None
    if (
        not isinstance(decoded, list)
        or not MIN_PLAN_STEPS <= len(decoded) <= MAX_PLAN_STEPS
    ):
        raise AssistantError(
            "A plan must contain 2–4 ordered steps. No code was generated."
        )
    steps: list[str] = []
    for item in decoded:
        if not isinstance(item, str):
            raise AssistantError(
                "Every plan step must be a non-empty string. No code was generated."
            )
        step = item.strip()
        if not step or len(step) > MAX_PLAN_STEP_CHARS:
            raise AssistantError(
                "Each plan step must contain 1–500 characters. "
                "No code was generated."
            )
        steps.append(step)
    return steps


def _request_plan(assistant: CodingAssistant, goal: str) -> list[str]:
    request = (
        "Break this coding goal into a short ordered implementation plan. "
        "Return only a valid JSON array of 2–4 concrete step strings, with no "
        "Markdown or explanation. Each step must be actionable and build on "
        "the previous step.\n\n"
        f"Goal:\n{goal}"
    )
    completion = assistant.respond(request, is_code=False)
    return _parse_plan_steps(completion.text)


def _validate_plan_candidate(
    assistant: CodingAssistant,
    code: str,
    *,
    final_step: bool,
) -> str | None:
    """Audit and validate a plan candidate, allowing at most three repairs."""
    rules = getattr(assistant, "active_specs", [])
    if not isinstance(rules, list):
        rules = []
    validation_rules = rules if final_step else []
    attempts = 0
    while True:
        digest = hashlib.sha256(code.encode("utf-8")).hexdigest()
        _append_audit_entry("code_candidate", SCRIPT_PATH.name, digest)
        _show_token_guard_warnings(code)
        violations = _verify_script_contract(code, validation_rules)
        if not violations:
            return code

        _append_audit_entry("failed_spec_validation", SCRIPT_PATH.name, digest)
        CONSOLE.print(Panel(
            "\n".join(violations),
            title="PLAN CANDIDATE INVALID",
            border_style="error",
        ))
        if attempts >= MAX_SPEC_REPAIRS:
            CONSOLE.print(
                "[warning]Automatic plan validation repair limit reached "
                f"({MAX_SPEC_REPAIRS} attempts). The plan was not saved.[/warning]"
            )
            return None
        attempts += 1
        CONSOLE.print(
            f"Requesting plan repair ({attempts}/{MAX_SPEC_REPAIRS})…"
        )
        code = _request_spec_fix(assistant, code, violations)


def _read_plan_baseline(assistant: CodingAssistant) -> tuple[str, str]:
    try:
        source = SCRIPT_PATH.read_text(encoding="utf-8")
    except FileNotFoundError:
        loaded_source = getattr(assistant, "loaded_script_snapshot", None)
        source = loaded_source if isinstance(loaded_source, str) else ""
    except UnicodeDecodeError:
        raise AssistantError(
            f"{SCRIPT_PATH.name} is not valid UTF-8 text."
        ) from None
    except OSError as error:
        raise AssistantError(
            f"Could not preserve the pre-plan script: {error}"
        ) from None
    target = (
        assistant.loaded_script_target
        if isinstance(getattr(assistant, "loaded_script_target", None), str)
        else SCRIPT_PATH.name
    )
    return source, target


def _handle_plan_command(assistant: CodingAssistant, goal: str) -> None:
    goal = goal.strip()
    if not goal:
        raise AssistantError("Usage: /plan <goal>")

    baseline, baseline_target = _read_plan_baseline(assistant)
    steps = _request_plan(assistant, goal)
    assistant.plan_baseline_snapshot = baseline
    assistant.plan_baseline_target = baseline_target
    CONSOLE.print(Panel(
        "\n".join(f"{index}. {step}" for index, step in enumerate(steps, 1)),
        title="Accepted plan",
        border_style="cyan",
    ))

    current_code = baseline
    for index, step in enumerate(steps, 1):
        request = (
            "Implement this milestone as a complete Python program in exactly "
            "one ```python code block, with no prose. Preserve existing "
            "functionality and build only this milestone onto the current "
            "script. Active /spec rules are mandatory requirements.\n\n"
            f"Overall goal:\n{goal}\n\n"
            f"Milestone {index} of {len(steps)}:\n{step}\n\n"
            f"Current working script:\n```python\n{current_code}```"
        )
        completion = assistant.respond(request, is_code=True)
        candidate = extract_code(completion.text)
        validated = _validate_plan_candidate(
            assistant, candidate, final_step=index == len(steps)
        )
        if validated is None:
            return
        current_code = validated
        CONSOLE.print(
            f"[success]Completed plan step {index}/{len(steps)}.[/success]"
        )

    added, removed = _line_diff_counts(baseline, current_code)
    CONSOLE.print(
        f"Plan progress: completed {len(steps)}/{len(steps)} steps · "
        f"cumulative changes +{added:,} / -{removed:,} lines."
    )
    _handle_generated_code(
        assistant,
        current_code,
        prevalidated=True,
        diff_baseline_override=baseline,
        diff_target_override=baseline_target,
    )


def _run_guarded_script(
    script_path: Path,
    arguments: list[str],
    allowed_domains: tuple[str, ...],
    event: str,
    policy_profile: str | None = None,
    policy: dict[str, Any] | None = None,
) -> subprocess.CompletedProcess[str]:
    script_path = script_path.resolve()
    script_name = _audit_display_name(script_path)
    script_hash = _script_sha256(script_path)
    CONSOLE.print(
        format_guard_badge(policy_profile)
    )
    CONSOLE.print(
        "[dim]Subprocess secret isolation (PATH, PYTHONPATH, LANG, LC_ALL, HOME) "
        "· output redacted · Python checks only; no OS sandbox.[/dim]"
    )
    try:
        child_environment = {
            key: value
            for key, value in os.environ.items()
            if key in SCRIPT_ENV_ALLOWLIST
        } | {ALLOWED_DOMAINS_ENV: ",".join(allowed_domains)}
        if policy_profile is not None and policy is not None:
            child_environment.update({
                POLICY_PROFILE_ENV: policy_profile,
                POLICY_SUBPROCESS_ENV: (
                    "1" if policy["allow_subprocess"] else "0"
                ),
            })
            if "write_paths" in policy:
                child_environment[POLICY_WRITE_PATHS_ENV] = json.dumps(
                    policy["write_paths"]
                )
        with CONSOLE.status(
            "Running guarded script…",
            spinner="dots",
            spinner_style="dim cyan",
        ):
            result = subprocess.run(
                [
                    sys.executable, str(RUNNER_PATH), str(script_path), *arguments,
                ],
                cwd=WORKSPACE_DIR,
                text=True,
                capture_output=True,
                timeout=SCRIPT_TIMEOUT_SECONDS,
                check=False,
                env=child_environment,
            )
        _append_audit_entry(
            event, script_name, script_hash, result.returncode, policy_profile
        )
        result.stdout = redact_sensitive_output(result.stdout or "")
        result.stderr = redact_sensitive_output(result.stderr or "")
        return result
    except subprocess.TimeoutExpired as error:
        stdout = error.stdout or ""
        stderr = error.stderr or ""
        if isinstance(stdout, bytes):
            stdout = stdout.decode("utf-8", errors="replace")
        if isinstance(stderr, bytes):
            stderr = stderr.decode("utf-8", errors="replace")
        _append_audit_entry(
            event, script_name, script_hash, 124, policy_profile
        )
        captured = redact_sensitive_output(
            "\n".join(part for part in (stdout, stderr) if part)
        )
        raise AssistantError(
            f"Script exceeded the {SCRIPT_TIMEOUT_SECONDS}-second timeout.\n{captured}"
        ) from None
    except OSError as error:
        _append_audit_entry(
            event, script_name, script_hash, 127, policy_profile
        )
        raise AssistantError(
            f"Could not run script: {redact_sensitive_output(str(error))}"
        ) from None


def _run_script(
    allowed_domains: tuple[str, ...] | None = None,
    policy_profile: str | None = None,
    policy: dict[str, Any] | None = None,
) -> subprocess.CompletedProcess[str]:
    if allowed_domains is None:
        allowed_domains = configured_allowed_domains("")
    return _run_guarded_script(
        SCRIPT_PATH, [], allowed_domains, "run_execution",
        policy_profile, policy,
    )


def _handle_tool_command(arguments: str) -> None:
    try:
        parsed = shlex.split(arguments)
    except ValueError as error:
        raise AssistantError(f"Could not parse /tool arguments: {error}") from None
    if not parsed:
        raise AssistantError("Usage: /tool <filename.py> [args...]")

    target = _resolve_tool_target(parsed[0])
    script_arguments = parsed[1:]
    policies = _load_tool_policies()
    if target.name in policies:
        policy_profile, policy = target.name, policies[target.name]
    else:
        try:
            source_code = target.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as error:
            raise AssistantError(
                f"Could not read {target.name} to propose its passport: {error}"
            ) from None
        policy_profile, policy = _select_passport_for_run(
            target.name, source_code
        )
    allowed_domains = tuple(policy["domains"])
    result = _run_guarded_script(
        target, script_arguments, allowed_domains, "tool_execution",
        policy_profile, policy,
    )
    stdout = redact_sensitive_output(result.stdout or "")
    stderr = redact_sensitive_output(result.stderr or "")
    if stdout.strip():
        CONSOLE.print(Panel(stdout.rstrip(), title="Tool output", border_style="cyan"))
    if result.returncode == 0:
        CONSOLE.print("[success]Tool finished successfully.[/success]")
    else:
        CONSOLE.print(Panel(
            stderr.strip() or f"Process exited with status {result.returncode}.",
            title=(
                "Foundry-Guard policy block"
                if _is_policy_block(stderr) else "Tool failed"
            ),
            border_style="error",
        ))


def _handle_generated_code(
    assistant: CodingAssistant,
    code: str,
    *,
    prevalidated: bool = False,
    diff_baseline_override: str | None = None,
    diff_target_override: str | None = None,
) -> None:
    compliant_code = (
        code if prevalidated else _ensure_spec_compliance(assistant, code)
    )
    if compliant_code is None:
        return
    code = compliant_code
    try:
        previous_contents = SCRIPT_PATH.read_bytes()
    except FileNotFoundError:
        previous_contents = None
    except OSError as error:
        raise AssistantError(
            f"Could not preserve the previous {SCRIPT_PATH.name}: {error}"
        ) from None
    previous_source = (
        previous_contents.decode("utf-8", errors="replace")
        if previous_contents is not None else None
    )
    if previous_source is not None:
        assistant.previous_working_script_snapshot = previous_source
    loaded_target = getattr(assistant, "loaded_script_target", None)
    loaded_snapshot = getattr(assistant, "loaded_script_snapshot", None)
    if diff_baseline_override is not None:
        diff_baseline = diff_baseline_override
        diff_target = diff_target_override or SCRIPT_PATH.name
    else:
        diff_baseline = (
            loaded_snapshot
            if isinstance(loaded_target, str)
            and isinstance(loaded_snapshot, str)
            else None
        )
        diff_target = (
            loaded_target if isinstance(loaded_target, str) else SCRIPT_PATH.name
        )
    _save_code(code)
    if diff_baseline is not None:
        _show_unified_diff(
            diff_baseline, code, diff_target, SCRIPT_PATH.name, compact=True
        )
    _show_code(code)
    traceback_repair_attempts = 0
    while True:
        choice = Prompt.ask(
            "[R]un (review the proposed passport; secrets isolated; "
            "output redacted), [F]ix, or [C]ontinue",
            choices=["r", "f", "c"],
            default="c",
            case_sensitive=False,
        ).lower()
        if choice == "c":
            return
        if choice == "f":
            try:
                fixed = _ask_for_user_fix(assistant, code)
                if fixed is None:
                    continue
                fixed = _ensure_spec_compliance(assistant, fixed)
                if fixed is None:
                    continue
                code = fixed
                traceback_repair_attempts = 0
                _save_code(code)
                if diff_baseline is not None:
                    _show_unified_diff(
                        diff_baseline, code, diff_target,
                        SCRIPT_PATH.name, compact=True,
                    )
                _show_code(code)
            except AssistantError as error:
                CONSOLE.print(Panel(str(error), title="Fix failed", border_style="error"))
            continue

        try:
            policy_profile, policy = _select_passport_for_run(
                SCRIPT_PATH.name, code, always_propose=True
            )
            result = _run_script(
                tuple(policy["domains"]), policy_profile, policy
            )
            stdout = redact_sensitive_output(result.stdout or "")
            stderr_output = redact_sensitive_output(result.stderr or "")
            if stdout.strip():
                CONSOLE.print(Panel(stdout.rstrip(), title="Script output", border_style="cyan"))
            if result.returncode == 0:
                CONSOLE.print("[success]Script finished successfully.[/success]")
                return
            stderr = stderr_output.strip() or f"Process exited with status {result.returncode}."
            if _is_policy_block(stderr):
                CONSOLE.print(Panel(
                    f"{stderr[-12000:]}\n\n"
                    "Foundry-Guard blocked this operation. The assistant will not "
                    "automatically change code to bypass the policy. Update the "
                    "request or the allowed-domain configuration, then choose Run "
                    "again explicitly.",
                    title="Foundry-Guard policy block",
                    border_style="error",
                ))
                return
            if traceback_repair_attempts >= MAX_TRACEBACK_REPAIRS:
                CONSOLE.print(
                    "[warning]Automatic traceback repair limit reached "
                    f"({MAX_TRACEBACK_REPAIRS} attempts). No further automatic "
                    "repair requests will be sent for this script.[/warning]"
                )
                continue
            CONSOLE.print(Panel(stderr[-12000:], title="Script traceback", border_style="error"))
            CONSOLE.print("Sending the traceback to the model for a corrected version…")
            traceback_repair_attempts += 1
            repaired = _request_error_fix(assistant, code, stderr)
            repaired = _ensure_spec_compliance(assistant, repaired)
            if repaired is None:
                return
            code = repaired
            _save_code(code)
            if diff_baseline is not None:
                _show_unified_diff(
                    diff_baseline, code, diff_target,
                    SCRIPT_PATH.name, compact=True,
                )
            _show_code(code)
            # The patched version is shown and saved, but is never rerun without
            # another explicit Run choice from the user.
            if traceback_repair_attempts >= MAX_TRACEBACK_REPAIRS:
                CONSOLE.print(
                    "[warning]Automatic traceback repair limit reached "
                    f"({MAX_TRACEBACK_REPAIRS} attempts). Review the patched script; "
                    "choose Run explicitly to execute it.[/warning]"
                )
        except AssistantError as error:
            CONSOLE.print(Panel(
                redact_sensitive_output(str(error)),
                title="Run or repair failed",
                border_style="error",
            ))
            if traceback_repair_attempts >= MAX_TRACEBACK_REPAIRS:
                CONSOLE.print(
                    "[warning]Automatic traceback repair limit reached "
                    f"({MAX_TRACEBACK_REPAIRS} attempts). No further automatic "
                    "repair requests will be sent for this script.[/warning]"
                )
            return


def _show_help() -> None:
    CONSOLE.print(
        "[bold cyan]Core Coding[/bold cyan]\n"
        "[cyan]/code <prompt>[/cyan] forces code generation; normal requests "
        "use automatic code-mode detection · "
        "[cyan]/plan <goal>[/cyan] builds a bounded 2–4 step plan, validates it, "
        "then asks before running · "
        "[cyan]/load <filename>[/cyan] loads a workspace Python file as the "
        "working script and context for the next code request · "
        "[cyan]/diff [filename][/cyan] compares workspace_script.py with the "
        "loaded snapshot or a workspace file · "
        "[cyan]/save <filename>[/cyan] saves workspace_script.py "
        "(adds .py when missing; backs up and asks before overwrite) · "
        "[cyan]/undo [filename][/cyan] restores a .bak backup "
        "(defaults to the latest saved or loaded target) · "
        "[cyan]/spec <rule>[/cyan] adds a session rule "
        "(contains:, not_contains:, def:, max_lines:<N>, or plain text) · "
        "[cyan]/spec clear[/cyan] clears rules · "
        "[cyan]/specs[/cyan] lists active rules\n\n"
        "[bold cyan]Governance & Security[/bold cyan]\n"
        "[cyan]/tool <filename.py> [args...][/cyan] runs a workspace Python "
        "file through Foundry-Guard with isolated secrets · "
        "[cyan]/policy[/cyan] or [cyan]/policy list[/cyan] lists tool "
        "passports · [cyan]/policy show <filename.py>[/cyan] shows the "
        "matching passport or fallback · [cyan]/policy init[/cyan] creates "
        "a deny-by-default policies.json without overwriting · "
        "Policy rules use domains, optional write_paths, and allow_subprocess; "
        "empty lists deny, while omitted write_paths allows normal workspace "
        "writes · [cyan]/audit[/cyan] verifies the full audit chain and shows "
        "up to 10 recent records\n\n"
        "[bold cyan]Data & Session[/bold cyan]\n"
        "[cyan]/db [file.db] tables[/cyan] lists workspace SQLite tables, "
        "columns, and row counts · "
        "[cyan]/db [file.db] <SELECT|WITH query>[/cyan] runs a read-only "
        "query (25 rows by default) · "
        "[cyan]/model[/cyan] shows the current model · "
        "[cyan]/model provider:model-id[/cyan] selects a model · "
        "[cyan]/context[/cyan] shows retained history and limits · "
        "[cyan]/clear[/cyan] clears conversation context · "
        "[cyan]/demo[/cyan] runs the offline Foundry-Guard self-test · "
        "[cyan]/help[/cyan] shows this guide · "
        "[cyan]/exit[/cyan] or [cyan]/quit[/cyan] exits\n\n"
        "Providers: Gemini, Groq, OpenRouter Qwen, a custom OpenAI-compatible "
        "endpoint, and reachable local Ollama. Use `/model` to inspect options.\n"
        "Foundry-Guard permits domains named in the code prompt plus "
        "api.hyperliquid.xyz and api.coingecko.com. Add baseline domains "
        f"with {BASELINE_DOMAINS_ENV} (comma-separated). Guarded subprocesses "
        "receive only PATH, PYTHONPATH, LANG, LC_ALL, and HOME when available; "
        "API keys and unrelated environment variables are not passed. Captured "
        "output is redacted before display or repair. Foundry-Guard checks Python "
        "socket calls and file writes; it is not an operating-system sandbox.\n"
        "Code requests are saved to workspace_script.py. Review code before "
        "choosing Run. [Token Guard] warns when Python files exceed 250 lines "
        "or functions exceed 60 lines; `/spec max_lines:<N>` enforces a "
        "positive file-line ceiling before saving or Run."
    )


def run_governed_demo() -> int:
    """Run deterministic Foundry-Guard checks in a disposable local workspace."""
    try:
        with tempfile.TemporaryDirectory(prefix="foundry-code-demo-") as temporary:
            workspace = Path(temporary)
            runner = workspace / "guard_runner.py"
            shutil.copyfile(RUNNER_PATH, runner)
            script = workspace / "workspace_script.py"
            env_file = workspace / ".env"
            env_file.write_text("DEMO_SECRET=not-used\n", encoding="utf-8")
            policies = workspace / POLICIES_FILENAME
            policies.write_text(json.dumps({
                "default": {
                    "domains": [],
                    "write_paths": [],
                    "allow_subprocess": False,
                }
            }), encoding="utf-8")

            class DemoAssistant:
                active_specs = ["def:required"]

                @staticmethod
                def respond(_request: str, *, is_code: bool) -> Completion:
                    if not is_code:
                        raise AssertionError("Demo repair must use code mode.")
                    return Completion(
                        "```python\ndef required():\n    return 'verified'\n```",
                        "offline-demo", "offline-demo", None, None,
                    )

            with (
                patch.object(sys.modules[__name__], "WORKSPACE_DIR", str(workspace)),
                patch.object(sys.modules[__name__], "SCRIPT_PATH", script),
                patch.object(sys.modules[__name__], "RUNNER_PATH", runner),
                patch.object(
                    sys.modules[__name__], "AUDIT_LEDGER_PATH",
                    workspace / "audit_ledger.jsonl",
                ),
                patch.object(
                    sys.modules[__name__], "AUDIT_HEAD_PATH",
                    workspace / "audit_ledger.head",
                ),
            ):
                repaired = _ensure_spec_compliance(
                    DemoAssistant(), "print('missing required function')\n"
                )
                spec_repaired = bool(
                    repaired and not validate_script_specs(repaired, ["def:required"])
                )
                CONSOLE.print(
                    "[success]/spec repair before execution passed[/success]"
                    if spec_repaired else "[error]/spec repair failed[/error]"
                )
                repair_executed = False
                if spec_repaired and repaired is not None:
                    script.write_text(repaired, encoding="utf-8")
                    repair_result = _run_guarded_script(
                        script, [], (), "run_execution", "default",
                        policy={
                            "domains": [],
                            "write_paths": [],
                            "allow_subprocess": False,
                        },
                    )
                    repair_executed = repair_result.returncode == 0
                CONSOLE.print(
                    "[success]Verified repaired script ran successfully[/success]"
                    if repair_executed else
                    "[error]Verified script execution failed[/error]"
                )

                network_script = workspace / "blocked_network.py"
                network_script.write_text(
                    "import socket\n"
                    "socket.create_connection(('unapproved.example', 443), timeout=0.1)\n",
                    encoding="utf-8",
                )
                network_result = _run_guarded_script(
                    network_script, [], (), "tool_execution", "default",
                    policy={"domains": [], "write_paths": [], "allow_subprocess": False},
                )
                network_blocked = (
                    network_result.returncode == 77
                    and "BLOCKED_BY_POLICY:" in network_result.stderr
                )
                CONSOLE.print(
                    "[success]Unauthorized domain was blocked[/success]"
                    if network_blocked else "[error]Unauthorized domain check failed[/error]"
                )

                env_script = workspace / "blocked_env.py"
                env_script.write_text(
                    "open('.env', encoding='utf-8').read()\n",
                    encoding="utf-8",
                )
                env_result = _run_guarded_script(
                    env_script, [], (), "tool_execution", "default",
                    policy={"domains": [], "write_paths": [], "allow_subprocess": False},
                )
                env_blocked = (
                    env_result.returncode == 77
                    and "BLOCKED_BY_POLICY: reading .env is not allowed"
                    in env_result.stderr
                )
                CONSOLE.print(
                    "[success].env read was blocked[/success]"
                    if env_blocked else "[error].env read check failed[/error]"
                )

                verification = verify_audit_ledger()
                audit_ok = bool(
                    verification["valid"]
                    and len(verification["entries"]) == 6
                    and all(
                        entry.get("entry_hash")
                        for entry in verification["entries"]
                    )
                )
                receipt = verification["entries"][-1].get("entry_hash", "") \
                    if verification["entries"] else ""
                CONSOLE.print(f"SHA-256 receipt: {receipt or 'unavailable'}")
                if audit_ok:
                    CONSOLE.print(
                        f"[success]Audit chain verified[/success] · "
                        f"{len(verification['entries'])} total record(s)"
                    )
                else:
                    CONSOLE.print(
                        f"[error]Audit chain verification failed at line "
                        f"{verification.get('line')}: {verification.get('error')} "
                        f"({len(verification['entries'])} record(s))[/error]"
                    )
                if (
                    spec_repaired and repair_executed and network_blocked
                    and env_blocked and audit_ok
                ):
                    CONSOLE.print(
                        "[success]Foundry-Code offline demo completed successfully."
                        "[/success]"
                    )
                    return 0
                CONSOLE.print("[error]Foundry-Code offline demo failed.[/error]")
        return 1
    except (AssistantError, OSError, shutil.Error) as error:
        CONSOLE.print(
            f"[error]Foundry-Code offline demo failed: "
            f"{redact_sensitive_output(str(error))}[/error]"
        )
        return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=f"Foundry-Code — {FOUNDRY_CODE_SUBTITLE}"
    )
    parser.add_argument(
        "--demo", action="store_true",
        help="run the offline Foundry-Guard self-test without an LLM",
    )
    arguments = parser.parse_args(argv if argv is not None else [])
    if arguments.demo:
        return run_governed_demo()

    try:
        _ensure_default_tool_policies()
    except AssistantError as error:
        CONSOLE.print(Panel(
            redact_sensitive_output(str(error)),
            title="Policy configuration error",
            border_style="error",
        ))
        return 2

    assistant = CodingAssistant()
    try:
        assistant.ensure_configured()
    except AssistantError as error:
        CONSOLE.print(Panel(str(error), title="API key required", border_style="error"))
        return 2

    CONSOLE.print(Panel(
        f"{FOUNDRY_CODE_SUBTITLE}\n"
        f"Active model: [bold]{assistant.provider}:{assistant.model}[/bold]\n"
        f"{FOUNDRY_CODE_GUIDANCE}",
        title="Foundry-Code",
        border_style="cyan",
    ))
    while True:
        try:
            with Live(
                get_renderable=lambda: _live_status_ribbon(assistant),
                console=CONSOLE,
                refresh_per_second=1,
                transient=True,
            ):
                user_text = Prompt.ask("[bold cyan]You[/bold cyan]").strip()
        except (EOFError, KeyboardInterrupt):
            CONSOLE.print("\n[info]Goodbye.[/info]")
            return 0
        if not user_text:
            continue
        CONSOLE.print("")
        parts = user_text.split(maxsplit=1)
        command = parts[0].lower()
        argument = parts[1] if len(parts) > 1 else ""
        if command in {"/exit", "/quit"}:
            CONSOLE.print("[info]Goodbye.[/info]")
            return 0
        if command == "/clear":
            assistant.clear_context()
            continue
        if command == "/plan":
            try:
                _handle_plan_command(assistant, argument)
            except AssistantError as error:
                CONSOLE.print(Panel(
                    redact_sensitive_output(str(error)),
                    title="Plan failed",
                    border_style="error",
                ))
            continue
        if command == "/context":
            assistant.show_context()
            continue
        if command == "/spec":
            if argument.strip().lower() == "clear":
                assistant.clear_spec_rules()
            else:
                try:
                    assistant.add_spec_rule(argument)
                except AssistantError as error:
                    CONSOLE.print(Panel(
                        str(error), title="Specification rule", border_style="error"
                    ))
            continue
        if command == "/specs":
            assistant.show_specs()
            continue
        if command == "/model":
            try:
                assistant.select_model(argument)
            except AssistantError as error:
                CONSOLE.print(Panel(str(error), title="Model selection", border_style="error"))
            continue
        if command == "/save":
            try:
                _save_working_script(argument, assistant)
            except AssistantError as error:
                CONSOLE.print(Panel(
                    redact_sensitive_output(str(error)),
                    title="Save failed",
                    border_style="error",
                ))
            continue
        if command == "/diff":
            try:
                _handle_diff_command(assistant, argument)
            except AssistantError as error:
                CONSOLE.print(Panel(
                    redact_sensitive_output(str(error)),
                    title="Diff unavailable",
                    border_style="error",
                ))
            continue
        if command == "/undo":
            try:
                _handle_undo_command(assistant, argument)
            except AssistantError as error:
                CONSOLE.print(Panel(
                    redact_sensitive_output(str(error)),
                    title="Restore failed",
                    border_style="error",
                ))
            continue
        if command == "/load":
            try:
                _load_script(assistant, argument)
            except AssistantError as error:
                CONSOLE.print(Panel(
                    redact_sensitive_output(str(error)),
                    title="Load failed",
                    border_style="error",
                ))
            continue
        if command == "/tool":
            try:
                _handle_tool_command(argument)
            except AssistantError as error:
                CONSOLE.print(Panel(
                    redact_sensitive_output(str(error)),
                    title="Tool command",
                    border_style="error",
                ))
            continue
        if command == "/policy":
            try:
                _handle_policy_command(argument)
            except AssistantError as error:
                CONSOLE.print(Panel(
                    redact_sensitive_output(str(error)),
                    title="Policy command",
                    border_style="error",
                ))
            continue
        if command == "/audit":
            _handle_audit_command()
            continue
        if command == "/demo":
            run_governed_demo()
            continue
        if command == "/db":
            try:
                _handle_db_command(argument)
            except AssistantError as error:
                CONSOLE.print(Panel(
                    redact_sensitive_output(str(error)),
                    title="Database command",
                    border_style="error",
                ))
            continue
        if command == "/help":
            _show_help()
            continue
        if command.startswith("/"):
            is_code, api_prompt = classify_request(user_text)
            if not is_code:
                CONSOLE.print("[warning]Unknown command. Use /help.[/warning]")
                continue
            if not api_prompt:
                CONSOLE.print("[warning]Usage: /code <prompt>[/warning]")
                continue
        else:
            is_code, api_prompt = classify_request(user_text)

        try:
            if is_code:
                assistant.current_allowed_domains = configured_allowed_domains(
                    api_prompt
                )
            completion = assistant.respond(api_prompt, is_code=is_code)
            if is_code:
                code = extract_code(completion.text)
                _handle_generated_code(assistant, code)
            else:
                CONSOLE.print(Panel(completion.text, title="Assistant", border_style="cyan"))
        except AssistantError as error:
            CONSOLE.print(Panel(str(error), title="Request failed", border_style="error"))
        except (EOFError, KeyboardInterrupt):
            CONSOLE.print("\n[info]Goodbye.[/info]")
            return 0


def cli_main() -> int:
    """Console-script entry point that forwards command-line arguments."""
    return main(sys.argv[1:])


def demo_main() -> int:
    """Run the offline demo through its dedicated console command."""
    return run_governed_demo()


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))