#!/usr/bin/env python3
"""Pipeline runner CLI for hl_funding.py and signal_watch.py."""

import argparse
import subprocess
import sys
import time


def run_step(cmd_args: list[str]) -> bool:
    """Run a single CLI command step using the current interpreter."""
    cmd = [sys.executable] + cmd_args
    print(f"\n[STEP START] Running: {' '.join(cmd)}")
    start_time = time.time()

    try:
        result = subprocess.run(cmd, check=False)
        elapsed = time.time() - start_time

        if result.returncode == 0:
            print(f"[STEP SUCCESS] Finished in {elapsed:.2f}s")
            return True
        else:
            print(
                f"[STEP FAILED] Command exited with non-zero code {result.returncode} after {elapsed:.2f}s"
            )
            return False
    except Exception as e:
        elapsed = time.time() - start_time
        print(f"[STEP ERROR] Exception raised after {elapsed:.2f}s: {e}")
        return False


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Zero-dependency pipeline runner for hl_funding.py and signal_watch.py"
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--once",
        action="store_true",
        help="Run the pipeline exactly once and exit",
    )
    group.add_argument(
        "--interval",
        type=int,
        default=60,
        help="Run the pipeline continuously with an interval of N seconds (default: 60)",
    )

    args = parser.parse_args()

    steps = [
        ["hl_funding.py", "--once", "--top", "5"],
        ["signal_watch.py"],
    ]

    if args.once:
        print("[PIPELINE] Starting single-pass execution (--once)")
        for step in steps:
            success = run_step(step)
            if not success:
                print(
                    "\n[PIPELINE FAILED] Step failed. Exiting with status 1.",
                    file=sys.stderr,
                )
                sys.exit(1)
        print("\n[PIPELINE SUCCESS] All steps completed successfully.")
    else:
        interval = args.interval
        print(
            f"[PIPELINE] Starting continuous execution loop (interval: {interval}s). Press Ctrl+C to exit."
        )
        try:
            while True:
                loop_start = time.time()
                print(
                    f"\n--- Pipeline Run Started at {time.strftime('%Y-%m-%d %H:%M:%S')} ---"
                )

                for step in steps:
                    success = run_step(step)
                    if not success:
                        print(
                            f"\n[PIPELINE FAILED] Step failed during continuous run. Exiting with status 1.",
                            file=sys.stderr,
                        )
                        sys.exit(1)

                elapsed = time.time() - loop_start
                print(
                    f"\n--- Pipeline Run Complete in {elapsed:.2f}s ---"
                )
                print(f"Sleeping for {interval} seconds...")
                time.sleep(interval)
        except KeyboardInterrupt:
            print("\n[PIPELINE] Interrupted by user. Exiting cleanly.")
            sys.exit(0)


if __name__ == "__main__":
    main()
