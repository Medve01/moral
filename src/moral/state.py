"""Load/save .moral/state.json with advisory locking."""

from __future__ import annotations

import json
import os
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from moral.schemas import StateFile

SUPPORTED_SCHEMA = "1.0"


class StateError(RuntimeError):
    pass


def state_path(path: str | Path) -> Path:
    return Path(path)


def load_state(path: str | Path) -> StateFile:
    p = state_path(path)
    if not p.exists():
        return StateFile()
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        raise StateError(f"Corrupt state file {p}: {e}") from e
    version = raw.get("schema_version", "1.0")
    if version != SUPPORTED_SCHEMA:
        raise StateError(
            f"Unsupported state schema_version={version!r}; only '{SUPPORTED_SCHEMA}' is supported. "
            "Do not hand-edit production state; wait for a migrator."
        )
    return StateFile.model_validate(raw)


def save_state(path: str | Path, state: StateFile, runs_retention: int = 50) -> None:
    p = state_path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    # Retention
    if runs_retention > 0 and len(state.runs) > runs_retention:
        state.runs = state.runs[-runs_retention:]
    data = state.model_dump(mode="json")
    fd, tmp = tempfile.mkstemp(dir=str(p.parent), prefix=".state-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, sort_keys=False)
            f.write("\n")
        os.replace(tmp, p)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


@contextmanager
def state_lock(path: str | Path) -> Iterator[None]:
    """Advisory file lock next to state path (POSIX flock)."""
    p = state_path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    lock_path = p.parent / f".{p.name}.lock"
    lock_path.touch(exist_ok=True)
    import fcntl

    with open(lock_path, "a+", encoding="utf-8") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(lf.fileno(), fcntl.LOCK_UN)


def next_finding_id(state: StateFile) -> str:
    max_n = 0
    for fid in state.findings:
        if fid.startswith("SEC-"):
            try:
                max_n = max(max_n, int(fid.split("-", 1)[1]))
            except ValueError:
                continue
    return f"SEC-{max_n + 1:03d}"
