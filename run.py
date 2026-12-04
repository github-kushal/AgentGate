"""Unified launcher for AGENTGATE backend, database seeding, and Streamlit dashboard."""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
from pathlib import Path

os.environ.setdefault("DISABLE_SQLALCHEMY_CEXT_RUNTIME", "1")

BASE_DIR = Path(__file__).resolve().parent


def main() -> None:
    parser = argparse.ArgumentParser(description="Run AGENTGATE services.")
    parser.add_argument(
        "mode",
        nargs="?",
        default="backend",
        choices=["backend", "dashboard", "all", "seed"],
        help="Component to run (default: backend - launches modern web gateway UI).",
    )
    parser.add_argument("--host", default="127.0.0.1", help="FastAPI host.")
    parser.add_argument("--port", type=int, default=8000, help="FastAPI port.")
    parser.add_argument("--dashboard-port", type=int, default=8501, help="Streamlit port.")
    args = parser.parse_args()

    from scripts.seed_data import main as seed_main

    if args.mode == "seed":
        seed_main()
        return

    # Always ensure DB & sample workspace are seeded before launching services
    seed_main()

    if args.mode == "backend":
        subprocess.run(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "backend.main:app",
                "--host",
                args.host,
                "--port",
                str(args.port),
            ],
            cwd=str(BASE_DIR),
            check=True,
        )
        return

    if args.mode == "dashboard":
        env = os.environ.copy()
        env.setdefault("AGENTGATE_API_URL", f"http://{args.host}:{args.port}")
        subprocess.run(
            [
                sys.executable,
                "-m",
                "streamlit",
                "run",
                "dashboard/app.py",
                "--server.port",
                str(args.dashboard_port),
            ],
            cwd=str(BASE_DIR),
            env=env,
            check=True,
        )
        return

    # Run both backend and Streamlit dashboard
    env = os.environ.copy()
    env.setdefault("AGENTGATE_API_URL", f"http://{args.host}:{args.port}")

    backend_proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "backend.main:app",
            "--host",
            args.host,
            "--port",
            str(args.port),
        ],
        cwd=str(BASE_DIR),
        env=env,
    )
    time.sleep(2)
    dashboard_proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "streamlit",
            "run",
            "dashboard/app.py",
            "--server.port",
            str(args.dashboard_port),
        ],
        cwd=str(BASE_DIR),
        env=env,
    )
    try:
        backend_proc.wait()
    except KeyboardInterrupt:
        print("\nShutting down AGENTGATE...")
    finally:
        dashboard_proc.terminate()
        backend_proc.terminate()


if __name__ == "__main__":
    main()
