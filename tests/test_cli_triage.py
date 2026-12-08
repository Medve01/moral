"""CLI triage commands: list/show/accept/unaccept/reopen + argparse."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from moral.cli import build_parser, main
from moral.commands import CommandError, cmd_accept, cmd_list, cmd_reopen, cmd_show, cmd_unaccept
from moral.config import MoralConfig
from moral.state import load_state, save_state
from tests.conftest import make_finding, make_record
from moral.schemas import StateFile


@pytest.fixture
def state_repo(tmp_path: Path) -> tuple[Path, MoralConfig]:
    root = tmp_path / "repo"
    root.mkdir()
    cfg = MoralConfig()
    cfg.state.path = ".moral/state.json"
    state = StateFile(
        findings={
            "SEC-001": make_record("SEC-001", "open", make_finding(title="Open one")),
            "SEC-002": make_record(
                "SEC-002",
                "resolved",
                make_finding(title="Resolved one", file_path="b.py", symbol_name="b"),
            ),
            "SEC-003": make_record(
                "SEC-003",
                "accepted_risk",
                make_finding(title="Accepted one", file_path="c.py", symbol_name="c"),
                accepted_risk_reason="WAF",
            ),
        }
    )
    save_state(root / cfg.state.path, state)
    return root, cfg


class TestTriageCommands:
    def test_list_open_default(self, state_repo, capsys):
        root, cfg = state_repo
        assert cmd_list(root, cfg, status="open") == 0
        out = capsys.readouterr().out
        assert "SEC-001" in out
        assert "SEC-002" not in out
        assert "SEC-003" not in out

    def test_list_all(self, state_repo, capsys):
        root, cfg = state_repo
        cmd_list(root, cfg, status="all")
        out = capsys.readouterr().out
        assert "SEC-001" in out and "SEC-002" in out and "SEC-003" in out

    def test_list_resolved_and_accepted(self, state_repo, capsys):
        root, cfg = state_repo
        cmd_list(root, cfg, status="resolved")
        assert "SEC-002" in capsys.readouterr().out
        cmd_list(root, cfg, status="accepted_risk")
        assert "SEC-003" in capsys.readouterr().out

    def test_show(self, state_repo, capsys):
        root, cfg = state_repo
        assert cmd_show(root, cfg, "SEC-001") == 0
        data = json.loads(capsys.readouterr().out)
        assert data["status"] == "open"
        assert data["data"]["id"] == "SEC-001"

    def test_show_unknown(self, state_repo):
        root, cfg = state_repo
        with pytest.raises(CommandError, match="Unknown"):
            cmd_show(root, cfg, "SEC-999")

    def test_accept_requires_reason(self, state_repo):
        root, cfg = state_repo
        with pytest.raises(CommandError, match="reason"):
            cmd_accept(root, cfg, "SEC-001", "   ")

    def test_accept_unaccept_roundtrip(self, state_repo, capsys):
        root, cfg = state_repo
        assert cmd_accept(root, cfg, "SEC-001", "Mitigated by WAF") == 0
        state = load_state(root / cfg.state.path)
        assert state.findings["SEC-001"].status == "accepted_risk"
        assert state.findings["SEC-001"].accepted_risk_reason == "Mitigated by WAF"

        assert cmd_unaccept(root, cfg, "SEC-001") == 0
        state = load_state(root / cfg.state.path)
        assert state.findings["SEC-001"].status == "open"
        assert state.findings["SEC-001"].accepted_risk_reason is None

    def test_unaccept_wrong_status(self, state_repo):
        root, cfg = state_repo
        with pytest.raises(CommandError, match="not accepted_risk"):
            cmd_unaccept(root, cfg, "SEC-001")

    def test_reopen_resolved(self, state_repo):
        root, cfg = state_repo
        assert cmd_reopen(root, cfg, "SEC-002") == 0
        state = load_state(root / cfg.state.path)
        assert state.findings["SEC-002"].status == "open"
        assert state.findings["SEC-002"].resolved_at is None

    def test_reopen_non_resolved(self, state_repo):
        root, cfg = state_repo
        with pytest.raises(CommandError, match="not resolved"):
            cmd_reopen(root, cfg, "SEC-001")


class TestCliArgparse:
    def test_parser_subcommands(self):
        p = build_parser()
        args = p.parse_args(["list", "--status", "all"])
        assert args.command == "list"
        assert args.status == "all"

    def test_main_list_via_cli(self, state_repo, monkeypatch, capsys):
        root, cfg = state_repo
        # Write config so main can load it
        import yaml

        (root / "moral.yaml").write_text(
            yaml.safe_dump(cfg.model_dump(mode="json"), sort_keys=False),
            encoding="utf-8",
        )
        # Prefer --root after the subcommand: parent+child both define --root,
        # and child defaults would otherwise override a pre-subcommand value.
        with pytest.raises(SystemExit) as ei:
            main(["list", "--root", str(root), "--status", "open"])
        assert ei.value.code == 0
        assert "SEC-001" in capsys.readouterr().out

    def test_main_show_unknown_exits_1(self, state_repo):
        root, cfg = state_repo
        import yaml

        (root / "moral.yaml").write_text(
            yaml.safe_dump(cfg.model_dump(mode="json"), sort_keys=False),
            encoding="utf-8",
        )
        with pytest.raises(SystemExit) as ei:
            main(["show", "--root", str(root), "SEC-404"])
        assert ei.value.code == 1

    def test_accept_via_main(self, state_repo):
        root, cfg = state_repo
        import yaml

        (root / "moral.yaml").write_text(
            yaml.safe_dump(cfg.model_dump(mode="json"), sort_keys=False),
            encoding="utf-8",
        )
        with pytest.raises(SystemExit) as ei:
            main(["accept", "--root", str(root), "SEC-001", "--reason", "ok"])
        assert ei.value.code == 0
        state = load_state(root / cfg.state.path)
        assert state.findings["SEC-001"].status == "accepted_risk"
