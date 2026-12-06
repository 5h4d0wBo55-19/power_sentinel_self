"""
SENTINEL - ERROR REMEDIATION | Unified Launcher
------------------------------------------------
Starts both:
  1. Monitored Web Application  -> http://127.0.0.1:8001/
  2. SENTINEL Remediation UI    -> http://127.0.0.1:8000/
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent


def main() -> None:
    env = os.environ.copy()
    monitored_port = env.get("MONITORED_APP_PORT", "8001")
    sentinel_port = env.get("SENTINEL_PORT", "8000")

    print("============================================================")
    print("  SENTINEL - ERROR REMEDIATION  |  Made by 4nonymous")
    print("============================================================")
    print(f"  Monitored Web App  : http://127.0.0.1:{monitored_port}/")
    print(f"  SENTINEL Dashboard : http://127.0.0.1:{sentinel_port}/")
    print("  Press Ctrl+C to stop both services.")
    print("============================================================")

    target_proc = subprocess.Popen([sys.executable, str(BASE_DIR / "monitored_app.py")], env=env)
    time.sleep(0.8)
    sentinel_proc = subprocess.Popen([sys.executable, str(BASE_DIR / "sentinel_engine.py")], env=env)

    try:
        while True:
            if target_proc.poll() is not None or sentinel_proc.poll() is not None:
                break
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("\nShutting down SENTINEL services...")
    finally:
        for proc in (sentinel_proc, target_proc):
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()


if __name__ == "__main__":
    main()
