"""Results shipping destinations (§3.1)."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Sequence

from moral.config import Destination, MoralConfig


class ResultsShippingError(RuntimeError):
    pass


OPTIONAL_REMOTES = frozenset({"s3", "gcs", "r2", "encrypted_remote"})


def is_public_repo(config: MoralConfig, env: dict[str, str] | None = None) -> bool:
    env = env or os.environ
    if config.results.public_repo:
        return True
    # GitHub Actions: github.event.repository.private == false
    private = env.get("MORAL_REPO_PRIVATE") or env.get("GITHUB_REPO_PRIVATE")
    if private is not None:
        return str(private).lower() in ("0", "false", "no")
    event_private = env.get("GITHUB_EVENT_REPOSITORY_PRIVATE")
    if event_private is not None:
        return str(event_private).lower() in ("0", "false", "no")
    return False


def validate_destinations(config: MoralConfig, env: dict[str, str] | None = None) -> list[Destination]:
    dests = config.results.resolved_destinations()
    public = is_public_repo(config, env)
    for d in dests:
        if d == "git_default_branch" and public:
            if not config.results.allow_default_branch_on_public:
                raise ResultsShippingError(
                    "Refusing results.destination=git_default_branch on a public repo. "
                    "Use git_orphan_branch, ci_artifacts, local_only, or a private bucket. "
                    "Override only with results.allow_default_branch_on_public: true (discouraged)."
                )
            print(
                "WARNING: committing findings to the default branch of a public repo "
                "(allow_default_branch_on_public=true).",
                file=sys.stderr,
            )
    return dests


def _git(root: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(root), *args],
        capture_output=True,
        text=True,
        check=check,
    )


def _paths_to_ship(root: Path, config: MoralConfig) -> list[Path]:
    paths = [
        root / config.state.path,
        root / config.reporting.output_dir,
    ]
    return [p for p in paths if p.exists()]


def ship_local_only(root: Path, config: MoralConfig) -> None:
    # Already written under .moral/; nothing extra.
    print(f"results: local_only — state/reports under {root / '.moral'}")


def ship_ci_artifacts(root: Path, config: MoralConfig) -> None:
    """
    Stage a directory for actions/upload-artifact.
    Sets MORAL_ARTIFACT_DIR hint; workflow should upload it.
    """
    staging = root / ".moral" / "ci-artifact"
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True, exist_ok=True)
    state_src = root / config.state.path
    reports_src = root / config.reporting.output_dir
    if state_src.exists():
        dest_state = staging / "state.json"
        dest_state.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(state_src, dest_state)
    if reports_src.exists():
        dest_reports = staging / "reports"
        if dest_reports.exists():
            shutil.rmtree(dest_reports)
        shutil.copytree(reports_src, dest_reports)
    marker = staging / "README.txt"
    marker.write_text(
        "moral CI artifact bundle. Upload this directory with actions/upload-artifact.\n",
        encoding="utf-8",
    )
    print(f"results: ci_artifacts staged at {staging}")


def ship_git_default_branch(root: Path, config: MoralConfig) -> None:
    paths = _paths_to_ship(root, config)
    if not paths:
        print("results: git_default_branch — nothing to commit", file=sys.stderr)
        return
    rels = [str(p.relative_to(root)) for p in paths]
    _git(root, "add", "--", *rels)
    status = _git(root, "status", "--porcelain", "--", *rels, check=False)
    if not status.stdout.strip():
        print("results: git_default_branch — no changes")
        return
    _git(
        root,
        "-c",
        "user.email=moral-bot@users.noreply.github.com",
        "-c",
        "user.name=moral-bot",
        "commit",
        "-m",
        "chore(moral): update security review state and reports",
        "--",
        *rels,
    )
    print("results: git_default_branch — committed state/reports on current branch")


def ship_git_orphan_branch(root: Path, config: MoralConfig) -> None:
    """Commit state+reports only to orphan branch; never update default branch tip."""
    branch = config.results.git.orphan_branch
    state_src = root / config.state.path
    reports_src = root / config.reporting.output_dir
    if not state_src.exists() and not reports_src.exists():
        print("results: git_orphan_branch — nothing to ship", file=sys.stderr)
        return

    # Remember current branch/ref
    head = _git(root, "rev-parse", "--abbrev-ref", "HEAD", check=False)
    current = head.stdout.strip() or "HEAD"

    # Create temp worktree-like approach via orphan checkout in a detached fashion:
    # Use a temporary index / orphan branch without disturbing working tree of source files.
    # Strategy: stash is too invasive. Instead:
    # 1. Create orphan branch if missing via plumbing in a separate git dir worktree.
    work = root / ".moral" / ".orphan-work"
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True, exist_ok=True)

    # Ensure orphan branch exists
    exists = _git(root, "rev-parse", "--verify", branch, check=False)
    if exists.returncode != 0:
        # Create orphan with empty tree then add files
        _git(root, "checkout", "--orphan", branch)
        _git(root, "rm", "-rf", ".", check=False)
        # Copy moral artifacts into repo root for this commit
        moral_dir = root / ".moral"
        # Only add state + reports (not orphan-work)
        add_paths: list[str] = []
        if state_src.exists():
            add_paths.append(str(state_src.relative_to(root)))
        if reports_src.exists():
            add_paths.append(str(reports_src.relative_to(root)))
        if add_paths:
            _git(root, "add", "-f", "--", *add_paths)
            _git(
                root,
                "-c",
                "user.email=moral-bot@users.noreply.github.com",
                "-c",
                "user.name=moral-bot",
                "commit",
                "-m",
                "chore(moral): initialize orphan state branch",
            )
        # Return to previous branch
        if current and current != "HEAD" and current != branch:
            _git(root, "checkout", current, check=False)
        else:
            _git(root, "checkout", "-", check=False)
        print(f"results: git_orphan_branch — created {branch}")
        shutil.rmtree(work, ignore_errors=True)
        return

    # Branch exists: update via worktree
    wt_add = _git(root, "worktree", "add", "--force", str(work), branch, check=False)
    if wt_add.returncode != 0:
        # Fallback: checkout branch, commit, checkout back
        _git(root, "checkout", branch)
        for src, rel in (
            (state_src, Path(config.state.path)),
            (reports_src, Path(config.reporting.output_dir)),
        ):
            if not src.exists():
                continue
            # When already on branch and paths are same workspace, just add
            pass
        add_paths = []
        if state_src.exists():
            add_paths.append(config.state.path)
        if reports_src.exists():
            add_paths.append(config.reporting.output_dir)
        _git(root, "add", "-f", "--", *add_paths)
        st = _git(root, "status", "--porcelain", "--", *add_paths, check=False)
        if st.stdout.strip():
            _git(
                root,
                "-c",
                "user.email=moral-bot@users.noreply.github.com",
                "-c",
                "user.name=moral-bot",
                "commit",
                "-m",
                "chore(moral): update security review state and reports",
            )
        if current and current != branch:
            _git(root, "checkout", current, check=False)
        print(f"results: git_orphan_branch — updated {branch}")
        shutil.rmtree(work, ignore_errors=True)
        return

    # Copy into worktree
    for src, name in ((state_src, "state.json"), (reports_src, "reports")):
        if not src.exists():
            continue
        dest = work / ".moral" / (Path(config.state.path).name if name == "state.json" else "reports")
        if name == "state.json":
            dest = work / config.state.path
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dest)
        else:
            dest = work / config.reporting.output_dir
            if dest.exists():
                shutil.rmtree(dest)
            shutil.copytree(src, dest)

    add_paths = []
    if (work / config.state.path).exists():
        add_paths.append(config.state.path)
    if (work / config.reporting.output_dir).exists():
        add_paths.append(config.reporting.output_dir)
    if add_paths:
        _git(work, "add", "-f", "--", *add_paths)
        st = _git(work, "status", "--porcelain", "--", *add_paths, check=False)
        if st.stdout.strip():
            _git(
                work,
                "-c",
                "user.email=moral-bot@users.noreply.github.com",
                "-c",
                "user.name=moral-bot",
                "commit",
                "-m",
                "chore(moral): update security review state and reports",
            )
    _git(root, "worktree", "remove", "--force", str(work), check=False)
    shutil.rmtree(work, ignore_errors=True)
    print(f"results: git_orphan_branch — updated {branch}")


def ship_remote_stub(dest: Destination, config: MoralConfig) -> None:
    print(
        f"results: {dest} is optional in MVP and not fully implemented. "
        f"Configure bucket={config.results.remote.bucket!r} prefix={config.results.remote.prefix!r} "
        f"encrypt={config.results.remote.encrypt}. "
        "Use local_only / git_orphan_branch / ci_artifacts for now.",
        file=sys.stderr,
    )


def ship_results(root: Path | str, config: MoralConfig, env: dict[str, str] | None = None) -> None:
    root = Path(root).resolve()
    dests = validate_destinations(config, env)
    for d in dests:
        if d == "local_only":
            ship_local_only(root, config)
        elif d == "ci_artifacts":
            ship_ci_artifacts(root, config)
        elif d == "git_default_branch":
            ship_git_default_branch(root, config)
        elif d == "git_orphan_branch":
            ship_git_orphan_branch(root, config)
        elif d in OPTIONAL_REMOTES:
            ship_remote_stub(d, config)
        else:
            raise ResultsShippingError(f"Unknown destination: {d}")
