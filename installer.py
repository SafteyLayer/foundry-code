# installer.py — Auto-install + Launch (Replit Nix Fixed)
import subprocess
import sys

print("Installing Flask + Transformers + Torch (2–3 min first time)...")
subprocess.run([sys.executable, "-m", "pip", "install", "flask", "torch", "transformers", "accelerate", "bitsandbytes", "sentencepiece", "--quiet"])

print("Launching Ultimate GPT Clone...")
import app  # This now runs with python3