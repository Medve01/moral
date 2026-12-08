"""Small git helpers."""

from __future__ import annotations

import subprocess
from pathlib import Path


def git_commit_sha(root: Path | str) -> str:
    root = Path(root)
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=True,
            timeout=30,
        )
        return proc.stdout.strip()
    except (subprocess.CalledProcessError, FileNotFoundError, subprocess.TimeoutExpired):
        return "unknown"


def git_repo_name(root: Path | str) -> str:
    root = Path(root).resolve()
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--show-toplevel"],
            capture_output=True,
            text=True,
            check=True,
            timeout=30,
        )
        return Path(proc.stdout.strip()).name
    except (subprocess.CalledProcessError, FileNotFoundError, subprocess.TimeoutExpired):
        return root.name
