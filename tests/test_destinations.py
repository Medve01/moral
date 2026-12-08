"""Results destinations: local_only, git_orphan, git_default, ci_artifacts, validation."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from moral.config import MoralConfig
from moral.results import (
    ResultsShippingError,
    ship_ci_artifacts,
    ship_git_default_branch,
    ship_local_only,
    ship_results,
    validate_destinations,
)
from moral.schemas import StateFile
from moral.state import save_state


def _git_repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "README.md").write_text("x\n", encoding="utf-8")
    subprocess.run(["git", "init"], cwd=root, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "t@e.com"], cwd=root, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "t"], cwd=root, check=True, capture_output=True)
    subprocess.run(["git", "add", "-A"], cwd=root, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "i"], cwd=root, check=True, capture_output=True)
    return root


def _seed_moral_outputs(root: Path, cfg: MoralConfig) -> None:
    save_state(root / cfg.state.path, StateFile())
    reports = root / cfg.reporting.output_dir
    reports.mkdir(parents=True, exist_ok=True)
    (reports / "LATEST.md").write_text("# report\n", encoding="utf-8")


class TestDestinationValidation:
    def test_public_refuses_default_branch(self):
        cfg = MoralConfig()
        cfg.results.public_repo = True
        cfg.results.destination = "git_default_branch"
        with pytest.raises(ResultsShippingError, match="git_default_branch"):
            validate_destinations(cfg)

    def test_public_detected_via_env(self):
        cfg = MoralConfig()
        cfg.results.public_repo = False
        cfg.results.destination = "git_default_branch"
        with pytest.raises(ResultsShippingError):
            validate_destinations(cfg, env={"MORAL_REPO_PRIVATE": "false"})

    def test_private_allows_default_branch(self):
        cfg = MoralConfig()
        cfg.results.public_repo = False
        cfg.results.destination = "git_default_branch"
        assert validate_destinations(cfg, env={"MORAL_REPO_PRIVATE": "true"}) == [
            "git_default_branch"
        ]

    def test_override_on_public_warns(self, capsys):
        cfg = MoralConfig()
        cfg.results.public_repo = True
        cfg.results.destination = "git_default_branch"
        cfg.results.allow_default_branch_on_public = True
        validate_destinations(cfg)
        assert "WARNING" in capsys.readouterr().err

    def test_remote_stubs_do_not_raise(self, tmp_path: Path, capsys):
        cfg = MoralConfig()
        cfg.results.destination = "s3"
        cfg.results.remote.bucket = "b"
        ship_results(tmp_path, cfg)
        assert "not fully implemented" in capsys.readouterr().err


class TestLocalAndArtifacts:
    def test_local_only(self, tmp_path: Path, capsys):
        cfg = MoralConfig()
        cfg.results.destination = "local_only"
        _seed_moral_outputs(tmp_path, cfg)
        ship_local_only(tmp_path, cfg)
        assert "local_only" in capsys.readouterr().out

    def test_ci_artifacts_staging(self, tmp_path: Path):
        cfg = MoralConfig()
        _seed_moral_outputs(tmp_path, cfg)
        ship_ci_artifacts(tmp_path, cfg)
        staging = tmp_path / ".moral" / "ci-artifact"
        assert (staging / "state.json").exists()
        assert (staging / "reports" / "LATEST.md").exists()
        assert (staging / "README.txt").exists()


class TestGitDestinations:
    def test_git_default_branch_commits(self, tmp_path: Path):
        root = _git_repo(tmp_path)
        cfg = MoralConfig()
        cfg.results.destination = "git_default_branch"
        cfg.results.public_repo = False
        _seed_moral_outputs(root, cfg)
        ship_git_default_branch(root, cfg)
        log = subprocess.run(
            ["git", "-C", str(root), "log", "-1", "--oneline"],
            capture_output=True,
            text=True,
            check=True,
        )
        assert "moral" in log.stdout.lower()

    def test_git_orphan_branch_creates_branch(self, tmp_path: Path):
        root = _git_repo(tmp_path)
        cfg = MoralConfig()
        cfg.results.destination = "git_orphan_branch"
        cfg.results.git.orphan_branch = "moral/state"
        cfg.results.public_repo = True
        _seed_moral_outputs(root, cfg)
        ship_results(root, cfg)
        # Branch should exist
        check = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--verify", "moral/state"],
            capture_output=True,
            text=True,
        )
        assert check.returncode == 0

    def test_ship_results_honors_list(self, tmp_path: Path):
        root = _git_repo(tmp_path)
        cfg = MoralConfig()
        cfg.results.public_repo = True
        cfg.results.destinations = ["local_only", "ci_artifacts"]
        _seed_moral_outputs(root, cfg)
        ship_results(root, cfg)
        assert (root / ".moral" / "ci-artifact" / "state.json").exists()
