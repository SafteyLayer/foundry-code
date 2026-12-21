"""A small, API-backed coding assistant for interactive terminal use."""

from __future__ import annotations

import json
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
from rich.prompt import Prompt
from rich.syntax import Syntax
from rich.theme import Theme


CONSOLE = Console(theme=Theme({
    "info": "cyan",
    "success": "green",
    "warning": "yellow",
    "error": "bold red",
}))

SYSTEM_PROMPT = (
    "You are a precise coding assistant. Answer questions normally. When asked to "
    "build, write, implement, or script something, return one complete, runnable "
    "Python program inside exactly one fenced code block that starts with "
    "```python on its own line. Do not put explanations before or after that "
    "code block. For code-fix requests, return the complete corrected program, "
    "not a diff. Never claim that code was executed unless the user explicitly "
    "chose Run and the CLI reports the result."
)

CODE_REQUEST_RE = re.compile(
    r"\b(build|write|create|implement|script|code|program|generate)\b", re.I
)
SCRIPT_PATH = Path(__file__).resolve().with_name("workspace_script.py")
REQUEST_TIMEOUT_SECONDS = 90
SCRIPT_TIMEOUT_SECONDS = 120
SCRIPT_ENV_ALLOWLIST = {
    "HOME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "PATH",
    "PATHEXT",
    "PYTHONIOENCODING",
    "PYTHONUNBUFFERED",
    "SYSTEMROOT",
    "TEMP",
    "TMP",
    "TMPDIR",
    "WINDIR",
}

PROVIDERS = {
    "openrouter": {
        "key": "OPENROUTER_API_KEY",
        "default_model": "anthropic/claude-sonnet-4",
        "endpoint": "https://openrouter.ai/api/v1/chat/completions",
    },
    "openai": {
        "key": "OPENAI_API_KEY",
        "default_model": "gpt-4o",
        "endpoint": "https://api.openai.com/v1/chat/completions",
    },
    "anthropic": {
        "key": "ANTHROPIC_API_KEY",
        "default_model": "claude-sonnet-4-20250514",
        "endpoint": "https://api.anthropic.com/v1/messages",
    },
}
PROVIDER_ORDER = ("openrouter", "openai", "anthropic")

# USD per million input/output tokens. Displayed totals are estimates; actual
# billing can differ by provider, model version, and cached-token treatment.
MODEL_PRICES = {
    "gpt-4o": (2.50, 10.00),
    "claude-sonnet-4": (3.00, 15.00),
    "claude-3.5-sonnet": (3.00, 15.00),
    "claude-opus-4": (15.00, 75.00),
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


def _usage_count(usage: dict[str, Any], *keys: str) -> int | None:
    for key in keys:
        value = usage.get(key)
        if isinstance(value, int) and value >= 0:
            return value
    return None


class CodingAssistant:
    def __init__(self) -> None:
        self.keys = {
            provider: os.environ.get(config["key"], "").strip()
            for provider, config in PROVIDERS.items()
            if os.environ.get(config["key"], "").strip()
        }
        self.messages: list[dict[str, str]] = []
        self.provider = next(
            (name for name in PROVIDER_ORDER if name in self.keys), ""
        )
        self.model = PROVIDERS[self.provider]["default_model"] if self.provider else ""
        self.total_input_tokens = 0
        self.total_output_tokens = 0
        self.known_cost_usd = 0.0
        self.cost_unknown_calls = 0
        self._last_request_is_code = False

    def ensure_configured(self) -> None:
        if not self.keys:
            raise AssistantError(
                "No supported API key is configured. Add OPENROUTER_API_KEY, "
                "OPENAI_API_KEY, or ANTHROPIC_API_KEY to the Replit Secrets tool, "
                "then restart this CLI."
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
                "`/model openai:gpt-4o` or "
                "`/model openrouter:anthropic/claude-sonnet-4`."
            )
        provider, model = selection.split(":", 1)
        provider, model = provider.lower().strip(), model.strip()
        if provider not in PROVIDERS:
            raise AssistantError(f"Unknown provider: {provider}")
        if provider not in self.keys:
            raise AssistantError(f"No API key is configured for {provider}.")
        if not model:
            raise AssistantError("A model ID is required.")
        self.provider, self.model = provider, model
        CONSOLE.print(f"Using [success]{provider}:{model}[/success]")

    def show_models(self) -> None:
        CONSOLE.print("\n[bold]Available providers[/bold]")
        for provider in self.available_providers():
            current = " (active)" if provider == self.provider else ""
            CONSOLE.print(
                f"  {provider}: default {PROVIDERS[provider]['default_model']}{current}"
            )
        CONSOLE.print(
            "Switch with [cyan]/model provider:model-id[/cyan] "
            "(example: /model openai:gpt-4o).\n"
        )

    def _request(self, provider: str, model: str) -> Completion:
        config = PROVIDERS[provider]
        key = self.keys[provider]
        headers = {"Content-Type": "application/json"}
        if provider == "anthropic":
            headers.update({
                "x-api-key": key,
                "anthropic-version": "2023-06-01",
            })
            payload: dict[str, Any] = {
                "model": model,
                "max_tokens": 4096,
                "temperature": 0.2 if self._last_request_is_code else 0.7,
                "system": SYSTEM_PROMPT,
                "messages": self.messages,
            }
        else:
            headers["Authorization"] = f"Bearer {key}"
            if provider == "openrouter":
                headers["HTTP-Referer"] = "https://replit.com/"
                headers["X-Title"] = "Dolphin AI Coding Assistant"
            payload = {
                "model": model,
                "messages": [{"role": "system", "content": SYSTEM_PROMPT}]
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
            if provider == "anthropic":
                content = data.get("content", [])
                text = "\n".join(
                    block.get("text", "")
                    for block in content
                    if block.get("type") == "text"
                ).strip()
                input_tokens = _usage_count(usage, "input_tokens")
                output_tokens = _usage_count(usage, "output_tokens")
            else:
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
        ordered = [self.provider] + [
            name for name in PROVIDER_ORDER if name != self.provider
        ]
        errors: list[str] = []
        for provider in ordered:
            if provider not in self.keys:
                continue
            model = (
                self.model
                if provider == self.provider
                else PROVIDERS[provider]["default_model"]
            )
            try:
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
                    self.provider, self.model = provider, model
                self._record_usage(completion)
                return completion
            except AssistantError as error:
                errors.append(f"{provider}: {error}")
        raise AssistantError("All configured providers failed:\n" + "\n".join(errors))

    def _record_usage(self, completion: Completion) -> None:
        if completion.input_tokens is not None:
            self.total_input_tokens += completion.input_tokens
        if completion.output_tokens is not None:
            self.total_output_tokens += completion.output_tokens
        price = _model_price(completion.model)
        if (
            price is not None
            and completion.input_tokens is not None
            and completion.output_tokens is not None
        ):
            self.known_cost_usd += (
                completion.input_tokens * price[0]
                + completion.output_tokens * price[1]
            ) / 1_000_000
        else:
            self.cost_unknown_calls += 1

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
        cost_note = (
            f" + {self.cost_unknown_calls} call(s) with unpriced/missing usage"
            if self.cost_unknown_calls else ""
        )
        CONSOLE.print(
            f"[info]Estimated session cost for priced calls:[/info] "
            f"${self.known_cost_usd:.6f}{cost_note} "
            "(provider billing may differ)"
        )

    def respond(self, text: str, *, is_code: bool) -> Completion:
        self.messages.append({"role": "user", "content": text})
        try:
            completion = self.complete(is_code=is_code)
        except AssistantError:
            self.messages.pop()
            raise
        self.messages.append({"role": "assistant", "content": completion.text})
        return completion

    def clear_context(self) -> None:
        self.messages.clear()
        CONSOLE.print(
            "[success]Conversation context cleared. Session usage totals are retained.[/success]"
        )


def _model_price(model: str) -> tuple[float, float] | None:
    lowered = model.lower()
    for known_model, price in MODEL_PRICES.items():
        if known_model in lowered:
            return price
    return None


def _save_code(code: str) -> None:
    try:
        SCRIPT_PATH.write_text(code, encoding="utf-8")
    except OSError as error:
        raise AssistantError(f"Could not save {SCRIPT_PATH.name}: {error}") from None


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


def _run_script() -> subprocess.CompletedProcess[str]:
    CONSOLE.print(
        "[warning]This runs generated code on this workspace with your account's "
        "permissions. Review it first. The timeout is not a security sandbox.[/warning]"
    )
    try:
        return subprocess.run(
            [sys.executable, str(SCRIPT_PATH)],
            cwd=SCRIPT_PATH.parent,
            text=True,
            capture_output=True,
            timeout=SCRIPT_TIMEOUT_SECONDS,
            check=False,
            env={
                key: value
                for key, value in os.environ.items()
                if key in SCRIPT_ENV_ALLOWLIST
            },
        )
    except subprocess.TimeoutExpired as error:
        stderr = error.stderr or ""
        if isinstance(stderr, bytes):
            stderr = stderr.decode("utf-8", errors="replace")
        raise AssistantError(
            f"Script exceeded the {SCRIPT_TIMEOUT_SECONDS}-second timeout.\n{stderr}"
        ) from None
    except OSError as error:
        raise AssistantError(f"Could not run script: {error}") from None


def _handle_generated_code(assistant: CodingAssistant, code: str) -> None:
    _save_code(code)
    _show_code(code)
    while True:
        choice = Prompt.ask(
            "[R]un, [F]ix, or [C]ontinue",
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
                code = fixed
                _save_code(code)
                _show_code(code)
            except AssistantError as error:
                CONSOLE.print(Panel(str(error), title="Fix failed", border_style="error"))
            continue

        try:
            result = _run_script()
            if result.stdout.strip():
                CONSOLE.print(Panel(result.stdout.rstrip(), title="Script output", border_style="cyan"))
            if result.returncode == 0:
                CONSOLE.print("[success]Script finished successfully.[/success]")
                return
            stderr = result.stderr.strip() or f"Process exited with status {result.returncode}."
            CONSOLE.print(Panel(stderr[-12000:], title="Script traceback", border_style="error"))
            CONSOLE.print("Sending the traceback to the model for a corrected version…")
            code = _request_error_fix(assistant, code, stderr)
            _save_code(code)
            _show_code(code)
            # The patched version is shown and saved, but is never rerun without
            # another explicit Run choice from the user.
        except AssistantError as error:
            CONSOLE.print(Panel(str(error), title="Run or repair failed", border_style="error"))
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
        "Commands: /model, /clear, /help, /exit",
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
        command, _, argument = user_text.partition(" ")
        command = command.lower()
        if command in {"/exit", "/quit"}:
            CONSOLE.print("[info]Goodbye.[/info]")
            return 0
        if command == "/clear":
            assistant.clear_context()
            continue
        if command == "/model":
            try:
                assistant.select_model(argument)
            except AssistantError as error:
                CONSOLE.print(Panel(str(error), title="Model selection", border_style="error"))
            continue
        if command == "/help":
            CONSOLE.print(
                "Commands: [cyan]/model[/cyan] · "
                "[cyan]/model provider:model-id[/cyan] · "
                "[cyan]/clear[/cyan] · [cyan]/exit[/cyan]\n"
                "Code requests are saved to workspace_script.py. Review code before "
                "choosing Run."
            )
            continue
        if command.startswith("/"):
            CONSOLE.print("[warning]Unknown command. Use /help.[/warning]")
            continue

        is_code = bool(CODE_REQUEST_RE.search(user_text))
        try:
            completion = assistant.respond(user_text, is_code=is_code)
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