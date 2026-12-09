"""Cross-repo --root / --config: moral checkout vs target scan root."""

from __future__ import annotations

import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml

from moral.cli import main, resolve_paths
from moral.commands import cmd_pack, cmd_run
from moral.config import MoralConfig, load_config
from moral.schemas import PassResult, RunUsage
from moral.state import load_state
from tests.conftest import make_finding
from tests.test_submit_collect import MagicStatus


def _init_git_repo(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    (path / "src").mkdir(exist_ok=True)
    (path / "src" / "app.py").write_text("def f():\n    return 1\n", encoding="utf-8")
    subprocess.run(["git", "init"], cwd=path, check=True, capture_output=True)
    subprocess.run(
        ["git", "config", "user.email", "test@example.com"],
        cwd=path,
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "config", "user.name", "Test"],
        cwd=path,
        check=True,
        capture_output=True,
    )
    subprocess.run(["git", "add", "-A"], cwd=path, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=path, check=True, capture_output=True)
    return path


def _write_cfg(path: Path, **overrides) -> MoralConfig:
    cfg = MoralConfig()
    cfg.privacy.acknowledge_anthropic_upload = True
    cfg.results.destination = "local_only"
    cfg.reporting.fail_on_incomplete = False
    cfg.reporting.fail_on_new_severity = "none"
    cfg.collect.poll_interval_seconds = 15
    for p in cfg.passes:
        p.enabled = p.id == "auth_access"
    for k, v in overrides.items():
        setattr(cfg, k, v)
    path.write_text(yaml.safe_dump(cfg.model_dump(mode="json"), sort_keys=False), encoding="utf-8")
    return load_config(path)


class TestResolvePaths:
    def test_default_config_under_root(self, tmp_path: Path):
        root = tmp_path / "target"
        root.mkdir()
        cwd = tmp_path / "moral-checkout"
        cwd.mkdir()
        resolved_root, config = resolve_paths(root_arg=str(root), config_arg=None, cwd=cwd)
        assert resolved_root == root.resolve()
        assert config == (root / "moral.yaml").resolve()

    def test_relative_config_from_cwd(self, tmp_path: Path):
        root = tmp_path / "target"
        root.mkdir()
        cwd = tmp_path / "moral-checkout"
        cwd.mkdir()
        (cwd / "moral.yaml").write_text("model: claude-fable-5-2\n", encoding="utf-8")
        resolved_root, config = resolve_paths(
            root_arg=str(root), config_arg="./moral.yaml", cwd=cwd
        )
        assert resolved_root == root.resolve()
        assert config == (cwd / "moral.yaml").resolve()

    def test_absolute_config(self, tmp_path: Path):
        root = tmp_path / "target"
        root.mkdir()
        cfg = tmp_path / "elsewhere" / "moral.yaml"
        cfg.parent.mkdir()
        cfg.write_text("model: x\n", encoding="utf-8")
        resolved_root, config = resolve_paths(
            root_arg=str(root), config_arg=str(cfg), cwd=tmp_path
        )
        assert config == cfg.resolve()


class TestCrossRepoRun:
    def test_run_with_root_and_cwd_config(self, tmp_path: Path, api_key, monkeypatch, capsys):
        """moral lives in checkout; scan target via --root; config from cwd."""
        checkout = tmp_path / "moral"
        target = tmp_path / "repo-to-scan"
        _init_git_repo(target)
        checkout.mkdir()
        cfg_path = checkout / "moral.yaml"
        _write_cfg(cfg_path)
        monkeypatch.chdir(checkout)

        finding = make_finding(file_path="src/app.py", symbol_name="f")
        with patch("moral.commands.submit_batch", return_value="msgbatch_xr"), patch(
            "moral.batch.get_client", return_value=object()
        ), patch(
            "moral.batch.get_batch_status", return_value=MagicStatus("ended")
        ), patch(
            "moral.commands.collect_batch_results",
            return_value=(
                [PassResult(pass_id="auth_access", kind="discovery", findings=[finding])],
                RunUsage(),
            ),
        ), patch("moral.batch.time.monotonic", return_value=0.0):
            with pytest.raises(SystemExit) as ei:
                main(
                    [
                        "run",
                        "--root",
                        str(target),
                        "--config",
                        "./moral.yaml",
                        "--i-understand-code-leaves-this-machine",
                    ]
                )
        assert ei.value.code == 0

        # Artifacts land in the target, not the moral checkout.
        assert (target / ".moral" / "state.json").exists()
        assert (target / ".moral" / "reports" / "LATEST.md").exists()
        assert not (checkout / ".moral" / "state.json").exists()
        state = load_state(target / ".moral" / "state.json")
        assert state.pending_batch is None
        assert state.findings

        err = capsys.readouterr().err
        assert "root:" in err
        assert str(target.resolve()) in err

    def test_default_config_from_target_root(self, tmp_path: Path, no_api_key, monkeypatch, capsys):
        checkout = tmp_path / "moral"
        target = tmp_path / "repo-to-scan"
        _init_git_repo(target)
        checkout.mkdir()
        _write_cfg(target / "moral.yaml")
        monkeypatch.chdir(checkout)

        with pytest.raises(SystemExit) as ei:
            main(["pack", "--root", str(target)])
        assert ei.value.code == 0
        out = capsys.readouterr().out
        assert "src/app.py" in out

    def test_pack_cmd_uses_explicit_root(self, tmp_path: Path, no_api_key):
        target = _init_git_repo(tmp_path / "other")
        cfg = _write_cfg(tmp_path / "moral.yaml")
        # Running from elsewhere: pack only the target tree.
        rc = cmd_pack(target, cfg)
        assert rc == 0
        assert (tmp_path / "other" / "src" / "app.py").exists()
