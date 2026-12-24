#!/usr/bin/env python3
"""Interactive launcher for the project's command-line tools."""

from __future__ import annotations

from math import ceil
import select
import subprocess
import sys
import time
from pathlib import Path

from rich.console import Console
from rich.live import Live
from rich.table import Table
from rich.text import Text

SELECTION_TIMEOUT_SECONDS = 5
PROJECT_ROOT = Path(__file__).resolve().parent
CONSOLE = Console()
SUBTITLE = (
    "Zero-cost, capability-governed AI coding and quant terminal powered by "
    "Foundry-Guard — cannot leak .env secrets or execute unverified code."
)

OPTIONS = {
    "1": ("Foundry-Code", ["main.py"]),
    "2": ("Crypto pipeline (once)", ["run_pipeline.py", "--once"]),
    "3": ("Crypto pipeline (continuous)", ["run_pipeline.py"]),
    "4": ("Local repository security scan", ["repo_auditor.py", "--path", "."]),
    "5": ("Offline Foundry-Guard demo", ["main.py", "--demo"]),
}
OPTION_SUBTITLES = {
    "1": "Interactive coding assistant",
    "2": "Refresh market data once",
    "3": "Keep the market pipeline running",
    "4": "Scan local repository files",
    "5": "Run offline security checks",
}


def build_menu_table() -> Table:
    """Return the aligned five-choice launcher menu."""
    table = Table.grid(padding=(0, 1))
    table.add_column(width=3, justify="right", style="bold cyan")
    table.add_column(style="bold")
    table.add_column(style="dim")
    for key, (label, _command) in OPTIONS.items():
        table.add_row(f"{key}.", label, OPTION_SUBTITLES[key])
    return table


def render_menu(console: Console | None = None) -> None:
    """Render the launcher heading and aligned, subtitled options."""
    output = console or CONSOLE
    output.print(Text("Foundry-Code", style="bold cyan"))
    output.print(Text(SUBTITLE, style="dim"))
    output.print("Choose what to run:")
    output.print(build_menu_table())


def format_countdown(remaining_seconds: int) -> Text:
    """Build one live line for the selection deadline."""
    if remaining_seconds <= 0:
        return Text("Starting Foundry-Code…", style="dim")
    return Text(
        f"Choose 1–5 · Foundry-Code starts in {remaining_seconds}s",
        style="dim",
    )


def choose_option() -> str:
    """Read one menu choice, defaulting to Foundry-Code after five seconds."""
    render_menu()
    deadline = time.monotonic() + SELECTION_TIMEOUT_SECONDS
    try:
        with Live(
            get_renderable=lambda: format_countdown(
                max(0, ceil(deadline - time.monotonic()))
            ),
            console=CONSOLE,
            refresh_per_second=4,
            transient=True,
        ):
            while True:
                remaining = max(0, deadline - time.monotonic())
                if remaining <= 0:
                    break
                ready, _, _ = select.select(
                    [sys.stdin], [], [], min(1.0, remaining)
                )
                if ready:
                    selection = sys.stdin.readline().strip()
                    if selection not in OPTIONS:
                        CONSOLE.print(
                            f"Invalid selection: {selection!r}. "
                            "Choose a number from 1 to 5."
                        )
                        return ""
                    return selection
    except (OSError, ValueError):
        pass
    CONSOLE.print("\nNo selection received; starting Foundry-Code.")
    return "1"


def main(argv: list[str] | None = None) -> int:
    arguments = sys.argv[1:] if argv is None else argv
    selection = "5" if "--demo" in arguments else choose_option()
    if not selection:
        return 2

    label, command = OPTIONS[selection]
    print(f"Starting {label}...")
    return subprocess.run(
        [sys.executable, str(PROJECT_ROOT / command[0]), *command[1:]],
        cwd=PROJECT_ROOT,
        check=False,
    ).returncode


if __name__ == "__main__":
    raise SystemExit(main())
