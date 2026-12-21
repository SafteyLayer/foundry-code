"""A small, API-backed coding assistant for interactive terminal use."""

from __future__ import annotations

import ast
import json
import keyword
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.syntax import Syntax
from rich.text import Text
from rich.theme import Theme


CONSOLE = Console(theme=Theme({
    "info": "cyan",
    "success": "green",
    "warning": "yellow",
    "error": "bold red",
}))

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
MAX_CONTEXT_TURNS = 6
MAX_CONTEXT_TOKENS = 6000
MAX_HISTORY_CONTENT_CHARS = 1500
MAX_LOAD_CHARS = 25_000
HISTORY_TRUNCATION_MARKER = "... [truncated in history]"
BASELINE_ALLOWED_DOMAINS = ("api.hyperliquid.xyz", "api.coingecko.com")
BASELINE_DOMAINS_ENV = "FOUNDRY_GUARD_BASELINE_DOMAINS"
ALLOWED_DOMAINS_ENV = "ALLOWED_DOMAINS"
RUNNER_PATH = Path(__file__).resolve().with_name("guard_runner.py")
DOMAIN_MENTION_RE = re.compile(
    r"(?<![\w.-])(?P<host>(?:[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?\.)+"
    r"[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?)(?::\d+)?",
    re.I,
)
POLICY_BLOCK_RE = re.compile(
    r"BLOCKED_(?:NETWORK_EGRESS|FILE_WRITE):", re.I
)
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
    "openrouter": {
        "key": "OPENROUTER_API_KEY",
        "default_model": "qwen/qwen-2.5-coder-32b-instruct:free",
        "endpoint": "https://openrouter.ai/api/v1/chat/completions",
    },
}
PROVIDER_ORDER = ("gemini", "openrouter")
FREE_MODELS = {
    "gemini": ("gemini-3.5-flash-lite",),
    "openrouter": (
        "qwen/qwen-2.5-coder-32b-instruct:free",
        "meta-llama/llama-3.3-70b-instruct:free",
    ),
}


class AssistantError(Exception):
    """An expected configuration, API, or response error safe to show the user."""


@dataclass
class Completion:
    text: str
    provider: str
    model: str
    input_tokens: int | None
    output_tokens: int | None


def extract_code(reply: str) -> str:
    """Return only the first Python/unlabelled fenced block, or fail explicitly."""
    match = re.search(r"```(?:python)?\n(.*?)```", reply, re.DOTALL)
    if not match or not match.group(1).strip():
        raise AssistantError(
            "The model did not return a fenced Python code block. "
            "Nothing was saved or executed; ask it to return a complete Python file."
        )
    return match.group(1).strip() + "\n"


def normalize_spec_rule(rule: str) -> str:
    """Validate and normalize a session-scoped script specification."""
    rule = rule.strip()
    if not rule:
        raise AssistantError("Usage: /spec <rule> or /spec clear")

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


def _usage_count(usage: dict[str, Any], *keys: str) -> int | None:
    for key in keys:
        value = usage.get(key)
        if isinstance(value, int) and value >= 0:
            return value
    return None


def _is_traceback_repair_request(text: str) -> bool:
    lowered = text.lower()
    return "captured stderr / traceback:" in lowered or "traceback below" in lowered


class CodingAssistant:
    def __init__(self) -> None:
        self.keys = {
            provider: os.environ.get(config["key"], "").strip()
            for provider, config in PROVIDERS.items()
            if os.environ.get(config["key"], "").strip()
        }
        self.messages: list[dict[str, str]] = []
        self.active_specs: list[str] = []
        self.provider = next(
            (name for name in PROVIDER_ORDER if name in self.keys), ""
        )
        self.model = PROVIDERS[self.provider]["default_model"] if self.provider else ""
        self.total_input_tokens = 0
        self.total_output_tokens = 0
        self._last_request_is_code = False
        self.loaded_script_context: tuple[str, str] | None = None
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
                "No free-tier API key is configured. Add GEMINI_API_KEY or "
                "OPENROUTER_API_KEY to Replit Secrets, then restart this CLI."
            )

    def available_providers(self) -> list[str]:
        return [name for name in PROVIDER_ORDER if name in self.keys]

    def select_model(self, selection: str) -> None:
        selection = selection.strip()
        if not selection:
            self.show_models()
            return
        if ":" not in selection:
            raise AssistantError(
                "Use `/model provider:model-id`, for example "
                "`/model gemini:gemini-3.5-flash-lite` or "
                "`/model openrouter:qwen/qwen-2.5-coder-32b-instruct:free`."
            )
        provider, model = selection.split(":", 1)
        provider, model = provider.lower().strip(), model.strip()
        if provider not in PROVIDERS:
            raise AssistantError(f"Unknown provider: {provider}")
        if provider not in self.keys:
            raise AssistantError(
                f"No {PROVIDERS[provider]['key']} is configured for {provider}."
            )
        if not model:
            raise AssistantError("A model ID is required.")
        if not _is_free_model(provider, model):
            raise AssistantError(
                "Only the configured free-tier models are enabled to prevent "
                "accidental paid API usage."
            )
        self.provider, self.model = provider, model
        CONSOLE.print(f"Using [success]{provider}:{model}[/success]")

    def show_models(self) -> None:
        CONSOLE.print("\n[bold]Free-tier models[/bold]")
        for provider in PROVIDER_ORDER:
            for model in FREE_MODELS[provider]:
                current = (
                    " (active)"
                    if provider == self.provider and model == self.model else ""
                )
                key_status = (
                    "key ready" if provider in self.keys
                    else f"requires {PROVIDERS[provider]['key']}"
                )
                CONSOLE.print(
                    f"  {provider}:{model} — $0.00 (Free Tier), "
                    f"{key_status}{current}"
                )
        CONSOLE.print(
            "Switch with [cyan]/model provider:model-id[/cyan] "
            "(choose one of the listed free-tier models). Provider quotas and "
            "availability can change.\n"
        )

    def _request(self, provider: str, model: str) -> Completion:
        config = PROVIDERS[provider]
        key = self.keys[provider]
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {key}",
        }
        if provider == "openrouter":
            headers["HTTP-Referer"] = "https://replit.com/"
            headers["X-Title"] = "Dolphin AI Coding Assistant"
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
        candidates = [(self.provider, self.model)]
        candidates.extend(
            (self.provider, model)
            for model in FREE_MODELS[self.provider]
            if model != self.model
        )
        for provider in PROVIDER_ORDER:
            if provider == self.provider or provider not in self.keys:
                continue
            candidates.extend((provider, model) for model in FREE_MODELS[provider])
        errors: list[str] = []
        tried: set[tuple[str, str]] = set()
        for provider, model in candidates:
            if provider not in self.keys or (provider, model) in tried:
                continue
            tried.add((provider, model))
            try:
                self._prune_history()
                with CONSOLE.status(
                    f"Contacting {provider} ({model})…",
                    spinner="dots",
                    spinner_style="cyan",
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

        input_label = (
            str(completion.input_tokens)
            if completion.input_tokens is not None else "not reported"
        )
        output_label = (
            str(completion.output_tokens)
            if completion.output_tokens is not None else "not reported"
        )
        CONSOLE.print(
            f"[info]Tokens this call:[/info] input {input_label} · "
            f"output {output_label} · [info]session:[/info] "
            f"{self.total_input_tokens} in / {self.total_output_tokens} out"
        )
        CONSOLE.print(
            "[success]Cost this call: $0.00 (Free Tier) · "
            "estimated session cost: $0.00 (Free Tier)[/success]"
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


def _resolve_save_target(filename: str) -> Path:
    filename = filename.strip()
    if not filename:
        raise AssistantError("Usage: /save <filename>")
    if "\0" in filename:
        raise AssistantError("The filename contains an invalid null character.")
    if ".." in Path(filename).parts:
        raise AssistantError("Path traversal using `..` is not allowed.")

    workspace = os.path.abspath(WORKSPACE_DIR)
    protected_names = ("main.py", "pyproject.toml", ".replit")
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

    try:
        SCRIPT_PATH.write_bytes(contents)
    except OSError as error:
        raise AssistantError(
            f"Could not hydrate {SCRIPT_PATH.name}: {error}"
        ) from None

    relative_name = os.path.relpath(target, WORKSPACE_DIR)
    assistant.loaded_script_context = (relative_name, source)
    CONSOLE.print(Panel(
        Text(
            f"Loaded {relative_name}\n"
            f"{len(source.splitlines()):,} lines · {len(contents):,} bytes"
        ),
        title="Workspace script loaded",
        border_style="green",
    ))


def _save_working_script(filename: str) -> None:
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
    if target.exists():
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


def _ensure_spec_compliance(
    assistant: CodingAssistant, code: str
) -> str | None:
    """Validate and, within a fixed cap, repair a candidate before it is saved."""
    rules = getattr(assistant, "active_specs", [])
    if not isinstance(rules, list):
        rules = []
    violations = validate_script_specs(code, rules)
    repair_attempts = 0
    while violations:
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
        violations = validate_script_specs(code, rules)
    return code


def _run_script(
    allowed_domains: tuple[str, ...] | None = None,
) -> subprocess.CompletedProcess[str]:
    if allowed_domains is None:
        allowed_domains = configured_allowed_domains("")
    CONSOLE.print(
        "[warning]This runs generated code on this workspace with your account's "
        "permissions. Subprocess secret isolation and output redaction are active: "
        "the subprocess receives only PATH, PYTHONPATH, LANG, LC_ALL, and HOME when "
        "available. Foundry-Guard checks Python socket calls and file writes; it is "
        "not an operating-system sandbox. Captured output is redacted before display "
        "or repair.[/warning]"
    )
    try:
        result = subprocess.run(
            [sys.executable, str(RUNNER_PATH), str(SCRIPT_PATH)],
            cwd=SCRIPT_PATH.parent,
            text=True,
            capture_output=True,
            timeout=SCRIPT_TIMEOUT_SECONDS,
            check=False,
            env={
                key: value
                for key, value in os.environ.items()
                if key in SCRIPT_ENV_ALLOWLIST
            } | {ALLOWED_DOMAINS_ENV: ",".join(allowed_domains)},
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
        captured = redact_sensitive_output(
            "\n".join(part for part in (stdout, stderr) if part)
        )
        raise AssistantError(
            f"Script exceeded the {SCRIPT_TIMEOUT_SECONDS}-second timeout.\n{captured}"
        ) from None
    except OSError as error:
        raise AssistantError(
            f"Could not run script: {redact_sensitive_output(str(error))}"
        ) from None


def _handle_generated_code(assistant: CodingAssistant, code: str) -> None:
    compliant_code = _ensure_spec_compliance(assistant, code)
    if compliant_code is None:
        return
    code = compliant_code
    _save_code(code)
    _show_code(code)
    traceback_repair_attempts = 0
    while True:
        allowed_domains = _assistant_allowed_domains(assistant)
        choice = Prompt.ask(
            "[R]un (allowed domains: "
            + (", ".join(allowed_domains) or "none")
            + "; secrets isolated; output redacted), [F]ix, or [C]ontinue",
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
                _show_code(code)
            except AssistantError as error:
                CONSOLE.print(Panel(str(error), title="Fix failed", border_style="error"))
            continue

        try:
            result = _run_script(allowed_domains)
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


def main() -> int:
    assistant = CodingAssistant()
    try:
        assistant.ensure_configured()
    except AssistantError as error:
        CONSOLE.print(Panel(str(error), title="API key required", border_style="error"))
        return 2

    CONSOLE.print(Panel(
        "API-backed Python coding assistant\n"
        f"Active model: [bold]{assistant.provider}:{assistant.model}[/bold]\n"
        "Free-tier models only; provider quotas and rate limits apply.\n"
        "Foundry-Guard restricts Python network calls and workspace writes.\n"
        "Commands: /code <prompt>, /load <filename>, /save <filename>, "
        "/spec <rule>, /spec clear, /specs, /model, /context, "
        "/clear, /help, /exit",
        title="Dolphin AI",
        border_style="cyan",
    ))
    while True:
        try:
            user_text = Prompt.ask("[bold cyan]You[/bold cyan]").strip()
        except (EOFError, KeyboardInterrupt):
            CONSOLE.print("\n[info]Goodbye.[/info]")
            return 0
        if not user_text:
            continue
        parts = user_text.split(maxsplit=1)
        command = parts[0].lower()
        argument = parts[1] if len(parts) > 1 else ""
        if command in {"/exit", "/quit"}:
            CONSOLE.print("[info]Goodbye.[/info]")
            return 0
        if command == "/clear":
            assistant.clear_context()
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
                _save_working_script(argument)
            except AssistantError as error:
                CONSOLE.print(Panel(
                    redact_sensitive_output(str(error)),
                    title="Save failed",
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
        if command == "/help":
            CONSOLE.print(
                "Commands: [cyan]/model[/cyan] · "
                "[cyan]/model provider:model-id[/cyan] · "
                "[cyan]/code <prompt>[/cyan] forces code generation · "
                "[cyan]/load <filename>[/cyan] loads a workspace Python file as "
                "the working script and context for the next code request · "
                "[cyan]/save <filename>[/cyan] copies workspace_script.py into "
                "the project (adds .py when missing; asks before overwrite) · "
                "[cyan]/spec <rule>[/cyan] adds a session rule "
                "(contains:, not_contains:, def:, or plain text) · "
                "[cyan]/spec clear[/cyan] clears rules · "
                "[cyan]/specs[/cyan] lists active rules · "
                "[cyan]/context[/cyan] shows retained history and limits · "
                "[cyan]/clear[/cyan] · [cyan]/exit[/cyan]\n"
                "Automatic code mode requires a programming keyword and an action "
                "verb; other questions get conversational answers.\n"
                "Free models: gemini:gemini-3.5-flash-lite, "
                "openrouter:qwen/qwen-2.5-coder-32b-instruct:free, "
                "openrouter:meta-llama/llama-3.3-70b-instruct:free.\n"
                "Foundry-Guard permits domains named in the code prompt plus "
                "api.hyperliquid.xyz and api.coingecko.com. Add baseline domains "
                f"with {BASELINE_DOMAINS_ENV} (comma-separated). These are "
                "Python-level checks, not an OS sandbox.\n"
                "Code requests are saved to workspace_script.py. Review code before "
                "choosing Run."
            )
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


if __name__ == "__main__":
    raise SystemExit(main())