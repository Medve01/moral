"""Integration-style pack → submit → collect → report with mocked Anthropic."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest
import yaml

from moral.cli import main
from moral.commands import cmd_accept, cmd_collect, cmd_list, cmd_pack, cmd_submit
from moral.config import MoralConfig, load_config
from moral.schemas import PassResult, RunUsage
from moral.state import load_state
from tests.conftest import FakeAnthropicClient, make_finding
from tests.test_submit_collect import MagicStatus


@pytest.fixture
def project(repo: Path) -> tuple[Path, MoralConfig]:
    cfg = MoralConfig()
    cfg.privacy.acknowledge_anthropic_upload = True
    cfg.results.destination = "local_only"
    cfg.results.public_repo = False
    cfg.reporting.fail_on_incomplete = False
    cfg.reporting.fail_on_new_severity = "none"
    cfg.collect.max_pending_age_hours = 24
    # Limit to one discovery pass for simpler assertions
    for p in cfg.passes:
        p.enabled = p.id == "auth_access"
    (repo / "moral.yaml").write_text(
        yaml.safe_dump(cfg.model_dump(mode="json"), sort_keys=False),
        encoding="utf-8",
    )
    return repo, load_config(repo / "moral.yaml")


class TestEndToEndMocked:
    def test_pack_submit_collect_report_triage(self, project, api_key, capsys):
        root, cfg = project
        assert cmd_pack(root, cfg) == 0

        fake = FakeAnthropicClient()
        with patch("moral.commands.submit_batch", side_effect=lambda *a, **k: fake._create(
            [{"custom_id": r.custom_id, "params": r.params} for r in a[0]]
        ).id):
            assert cmd_submit(root, cfg) == 0

        state = load_state(root / cfg.state.path)
        assert state.pending_batch is not None
        batch_id = state.pending_batch.batch_id
        assert (root / ".moral" / "last_batch_requests.jsonl").exists()
        assert (root / ".moral" / "pending_requests.json").exists()

        finding = make_finding(
            title="IDOR on get_user",
            file_path="src/app.py",
            symbol_name="get_user",
            severity="high",
        )

        with patch("moral.batch.get_client", return_value=fake), patch(
            "moral.commands.get_batch_status", return_value=MagicStatus("ended")
        ), patch(
            "moral.commands.collect_batch_results",
            return_value=(
                [PassResult(pass_id="auth_access", kind="discovery", findings=[finding])],
                RunUsage(
                    input_tokens=1000,
                    output_tokens=200,
                    cache_creation_tokens=800,
                    cache_read_tokens=100,
                    estimated_cost_usd=0.05,
                ),
            ),
        ):
            rc = cmd_collect(root, cfg)
        assert rc == 0

        state = load_state(root / cfg.state.path)
        assert state.pending_batch is None
        assert len(state.findings) == 1
        fid = next(iter(state.findings))
        assert state.findings[fid].status == "open"
        assert state.findings[fid].data.title == "IDOR on get_user"
        assert state.runs and state.runs[-1].batch_id == batch_id

        latest = (root / cfg.reporting.output_dir / "LATEST.md").read_text(encoding="utf-8")
        assert "IDOR on get_user" in latest
        assert "## New Findings" in latest
        assert "claude-fable-5-2" in latest

        cmd_list(root, cfg, status="open")
        assert fid in capsys.readouterr().out

        assert cmd_accept(root, cfg, fid, "Accepted for now") == 0
        assert load_state(root / cfg.state.path).findings[fid].status == "accepted_risk"

    def test_second_collect_is_noop(self, project, api_key, capsys):
        root, cfg = project
        # No pending
        assert cmd_collect(root, cfg) == 0
        assert cmd_collect(root, cfg) == 0
        out = capsys.readouterr().out.lower()
        assert out.count("nothing to collect") >= 2

    def test_cli_pack_exit_codes(self, project, no_api_key):
        root, cfg = project
        with pytest.raises(SystemExit) as ei:
            main(["pack", "--root", str(root), "--config", str(root / "moral.yaml")])
        assert ei.value.code == 0

    def test_public_repo_collect_refuses_default_branch_shipping(self, project, api_key):
        root, cfg = project
        cfg.results.public_repo = True
        cfg.results.destination = "git_default_branch"
        cfg.results.allow_default_branch_on_public = False
        (root / "moral.yaml").write_text(
            yaml.safe_dump(cfg.model_dump(mode="json"), sort_keys=False),
            encoding="utf-8",
        )
        cfg = load_config(root / "moral.yaml")

        with patch("moral.commands.submit_batch", return_value="msgbatch_pub"):
            assert cmd_submit(root, cfg) == 0

        with patch("moral.batch.get_client", return_value=object()), patch(
            "moral.commands.get_batch_status", return_value=MagicStatus("ended")
        ), patch(
            "moral.commands.collect_batch_results",
            return_value=(
                [
                    PassResult(
                        pass_id="auth_access",
                        kind="discovery",
                        findings=[make_finding(severity="low", confidence="high")],
                    )
                ],
                RunUsage(),
            ),
        ):
            rc = cmd_collect(root, cfg)
        # Shipping error → exit 1
        assert rc == 1

    def test_run_chains_submit_and_collect(self, project, api_key):
        from moral.commands import cmd_run

        root, cfg = project
        finding = make_finding(file_path="src/auth.py", symbol_name="check")

        with patch("moral.commands.submit_batch", return_value="msgbatch_run"), patch(
            "moral.batch.get_client", return_value=object()
        ), patch("moral.commands.get_batch_status", return_value=MagicStatus("ended")), patch(
            "moral.commands.collect_batch_results",
            return_value=(
                [PassResult(pass_id="auth_access", kind="discovery", findings=[finding])],
                RunUsage(),
            ),
        ), patch("moral.commands.wait_for_batch", return_value=MagicStatus("ended")):
            # cmd_run uses collect --wait which calls wait_for_batch
            # Need to patch wait_for_batch in commands module
            with patch("moral.commands.wait_for_batch", return_value=MagicStatus("ended")):
                rc = cmd_run(root, cfg)

        assert rc == 0
        state = load_state(root / cfg.state.path)
        assert state.pending_batch is None
        assert state.findings
