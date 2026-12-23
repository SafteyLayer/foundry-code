#!/usr/bin/env python3
"""Interactive launcher for the project's command-line tools."""

from __future__ import annotations

import select
import subprocess
import sys
from pathlib import Path


SELECTION_TIMEOUT_SECONDS = 5
PROJECT_ROOT = Path(__file__).resolve().parent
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


def choose_option() -> str:
    """Read one menu choice, defaulting to Foundry-Code after five seconds."""
    print(f"Foundry-Code — {SUBTITLE}")
    print("Choose what to run:")
    for key, (label, command) in OPTIONS.items():
        display_command = " ".join([sys.executable, *command])
        print(f"  {key}. {label}  ({display_command})")
    print(
        f"\nChoose 1–5 within {SELECTION_TIMEOUT_SECONDS} seconds "
        "or Foundry-Code will start automatically: ",
        end="",
        flush=True,
    )

    try:
        ready, _, _ = select.select(
            [sys.stdin], [], [], SELECTION_TIMEOUT_SECONDS
        )
    except (OSError, ValueError):
        ready = []

    if not ready:
        print("\nNo selection received; starting Foundry-Code.")
        return "1"

    selection = sys.stdin.readline().strip()
    if selection not in OPTIONS:
        print(f"Invalid selection: {selection!r}. Choose a number from 1 to 5.")
        return ""

    return selection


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
