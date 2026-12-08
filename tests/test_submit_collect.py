"""Submit/collect: pending/retry/24h fail, idempotent collect, mocked Anthropic paths."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import pytest

from moral.batch import (
    BatchRequestSpec,
    collect_batch_results,
    pending_age_hours,
    submit_batch,
)
from moral.commands import CommandError, cmd_collect, cmd_submit
from moral.config import MoralConfig
from moral.parse import parse_discovery, parse_verify
from moral.schemas import PassResult, PendingBatch, RunUsage, StateFile
from moral.state import load_state, save_state
from tests.conftest import (
    FakeAnthropicClient,
    FakeBatchMessage,
    FakeBatchResultItem,
    discovery_json,
    make_finding,
    verify_json,
)


def _cfg() -> MoralConfig:
    cfg = MoralConfig()
    cfg.privacy.acknowledge_anthropic_upload = True
    cfg.results.destination = "local_only"
    cfg.reporting.fail_on_incomplete = False
    cfg.reporting.fail_on_new_severity = "none"
    cfg.collect.max_pending_age_hours = 24
    return cfg


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class TestPendingAndForce:
    def test_submit_refuses_duplicate_pending(self, repo: Path, api_key):
        cfg = _cfg()
        save_state(
            repo / cfg.state.path,
            StateFile(
                pending_batch=PendingBatch(
                    batch_id="msgbatch_old",
                    commit_sha="x",
                    submitted_at="2026-12-08T00:00:00Z",
                )
            ),
        )
        with pytest.raises(CommandError, match="pending_batch"):
            cmd_submit(repo, cfg, force=False)

    def test_submit_force_abandons_and_warns(self, repo: Path, api_key, capsys):
        cfg = _cfg()
        save_state(
            repo / cfg.state.path,
            StateFile(
                pending_batch=PendingBatch(
                    batch_id="msgbatch_old",
                    commit_sha="x",
                    submitted_at="2026-12-08T00:00:00Z",
                )
            ),
        )
        with patch("moral.commands.submit_batch", return_value="msgbatch_new"):
            rc = cmd_submit(repo, cfg, force=True)
        assert rc == 0
        err = capsys.readouterr().err
        assert "WARNING" in err
        assert load_state(repo / cfg.state.path).pending_batch.batch_id == "msgbatch_new"

    def test_submit_requires_api_key(self, repo: Path, no_api_key):
        with pytest.raises(CommandError, match="ANTHROPIC_API_KEY"):
            cmd_submit(repo, _cfg(), dry_run=False)

    def test_submit_dry_run_no_key(self, repo: Path, no_api_key):
        assert cmd_submit(repo, _cfg(), dry_run=True) == 0
        assert (repo / ".moral" / "last_batch_requests.jsonl").exists()

    def test_submit_over_token_budget(self, repo: Path, api_key):
        cfg = _cfg()
        cfg.context.max_input_tokens = 1
        with pytest.raises(CommandError, match="max_input_tokens") as ei:
            cmd_submit(repo, cfg, dry_run=True)
        assert ei.value.exit_code == 2


class TestCollectIdempotent:
    def test_collect_noop_without_pending(self, repo: Path, api_key, capsys):
        cfg = _cfg()
        save_state(repo / cfg.state.path, StateFile())
        assert cmd_collect(repo, cfg) == 0
        assert "nothing to collect" in capsys.readouterr().out.lower()

    def test_collect_still_pending_exits_0(self, repo: Path, api_key, capsys):
        cfg = _cfg()
        save_state(
            repo / cfg.state.path,
            StateFile(
                pending_batch=PendingBatch(
                    batch_id="msgbatch_p",
                    commit_sha="abc",
                    submitted_at=_now_iso(),
                )
            ),
        )
        pending_batch = MagicStatus("in_progress")
        with patch("moral.batch.get_client", return_value=object()), patch(
            "moral.commands.get_batch_status", return_value=pending_batch
        ):
            rc = cmd_collect(repo, cfg, wait=False)
        assert rc == 0
        assert "still pending" in capsys.readouterr().out.lower()
        assert load_state(repo / cfg.state.path).pending_batch is not None

    def test_collect_marks_failed_after_max_age(self, repo: Path, api_key, capsys):
        cfg = _cfg()
        old = (datetime.now(timezone.utc) - timedelta(hours=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
        save_state(
            repo / cfg.state.path,
            StateFile(
                pending_batch=PendingBatch(
                    batch_id="msgbatch_old", commit_sha="abc", submitted_at=old
                )
            ),
        )
        assert cmd_collect(repo, cfg) == 1
        assert "older than" in capsys.readouterr().err.lower()
        assert load_state(repo / cfg.state.path).pending_batch is None

    def test_pending_age_hours(self):
        submitted = (datetime.now(timezone.utc) - timedelta(hours=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
        age = pending_age_hours(
            PendingBatch(batch_id="b", commit_sha="c", submitted_at=submitted)
        )
        assert 4.9 < age < 5.2


class MagicStatus:
    def __init__(self, status: str):
        self.processing_status = status
        self.id = "msgbatch_p"


class TestParseResiliencePaths:
    def test_refusal_discovery(self, tmp_path: Path):
        pr = parse_discovery(
            "auth_access",
            "nope",
            stop_reason="refusal",
            max_findings=10,
            raw_dir=tmp_path,
            batch_id="b",
        )
        assert pr.incomplete and pr.incomplete_reason == "refusal"

    def test_max_tokens_verify(self, tmp_path: Path):
        pr = parse_verify(
            "verify_open_0",
            "",
            stop_reason="max_tokens",
            raw_dir=tmp_path,
            batch_id="b",
        )
        assert pr.incomplete and pr.incomplete_reason == "max_tokens"

    def test_malformed_fenced_json(self):
        pr = parse_discovery(
            "auth_access",
            "```json\n{bad\n```",
            stop_reason="end_turn",
            max_findings=10,
        )
        assert pr.incomplete
        assert "parse_error" in (pr.incomplete_reason or "")

    def test_valid_fenced_discovery(self):
        text = f"```json\n{discovery_json([make_finding()])}\n```"
        pr = parse_discovery("auth_access", text, stop_reason="end_turn", max_findings=40)
        assert not pr.incomplete
        assert len(pr.findings) == 1


class TestCollectBatchResultsMock:
    def test_collect_parses_mixed_outcomes(self, moral_config, tmp_path: Path):
        fake = FakeAnthropicClient()
        f = make_finding()
        fake.default_results = [
            FakeBatchResultItem("discovery:auth_access", FakeBatchMessage(discovery_json([f]))),
            FakeBatchResultItem(
                "discovery:injection_input",
                FakeBatchMessage("I refuse", stop_reason="refusal"),
            ),
            FakeBatchResultItem(
                "discovery:crypto_secrets",
                FakeBatchMessage("not json", stop_reason="end_turn"),
            ),
            FakeBatchResultItem(
                "verify:verify_open_0",
                FakeBatchMessage(
                    verify_json(
                        [
                            {
                                "id": "SEC-001",
                                "verdict": "still_open",
                                "file_path": None,
                                "line_range": None,
                                "resolution_evidence": None,
                            }
                        ]
                    )
                ),
            ),
            FakeBatchResultItem("discovery:logic_infra", None, rtype="errored"),
        ]
        fake.batches["msgbatch_x"] = {"requests": []}
        results, usage = collect_batch_results(
            "msgbatch_x",
            None,
            moral_config,
            client=fake,
            raw_dir=tmp_path / "raw",
        )
        assert any(r.pass_id == "auth_access" and not r.incomplete for r in results)
        assert any(r.incomplete_reason == "refusal" for r in results)
        assert any(
            r.incomplete_reason and r.incomplete_reason.startswith("parse_error") for r in results
        )
        assert any(r.incomplete_reason == "batch_result:errored" for r in results)
        assert usage.input_tokens > 0

    def test_submit_batch_uses_client(self):
        fake = FakeAnthropicClient()
        specs = [
            BatchRequestSpec(
                custom_id="discovery:auth_access",
                pass_id="auth_access",
                kind="discovery",
                params={"model": "x"},
            )
        ]
        bid = submit_batch(specs, client=fake)
        assert bid.startswith("msgbatch_test_")
        assert len(fake.submitted) == 1


class TestCollectEndedReconcile:
    def test_collect_ended_writes_report_and_clears_pending(self, repo: Path, api_key):
        cfg = _cfg()
        save_state(
            repo / cfg.state.path,
            StateFile(
                pending_batch=PendingBatch(
                    batch_id="msgbatch_done",
                    commit_sha="abc1234",
                    submitted_at=_now_iso(),
                    discovery_pass_ids=["auth_access"],
                )
            ),
        )
        f = make_finding()
        ended = MagicStatus("ended")
        with patch("moral.batch.get_client", return_value=object()), patch(
            "moral.commands.get_batch_status", return_value=ended
        ), patch(
            "moral.commands.collect_batch_results",
            return_value=(
                [PassResult(pass_id="auth_access", kind="discovery", findings=[f])],
                RunUsage(input_tokens=10, output_tokens=5),
            ),
        ):
            rc = cmd_collect(repo, cfg, wait=False)

        assert rc == 0
        loaded = load_state(repo / cfg.state.path)
        assert loaded.pending_batch is None
        assert loaded.findings
        assert (repo / cfg.reporting.output_dir / "LATEST.md").exists()
        assert loaded.runs

    def test_fail_on_new_severity_exit_code_on_collect(self, repo: Path, api_key):
        cfg = _cfg()
        cfg.reporting.fail_on_new_severity = "high"
        cfg.reporting.fail_on_incomplete = False
        save_state(
            repo / cfg.state.path,
            StateFile(
                pending_batch=PendingBatch(
                    batch_id="msgbatch_done",
                    commit_sha="abc1234",
                    submitted_at=_now_iso(),
                )
            ),
        )
        f = make_finding(severity="critical")
        with patch("moral.batch.get_client", return_value=object()), patch(
            "moral.commands.get_batch_status", return_value=MagicStatus("ended")
        ), patch(
            "moral.commands.collect_batch_results",
            return_value=(
                [PassResult(pass_id="auth_access", kind="discovery", findings=[f])],
                RunUsage(),
            ),
        ):
            rc = cmd_collect(repo, cfg)
        assert rc == 1

    def test_fail_on_incomplete_exit_code_on_collect(self, repo: Path, api_key):
        cfg = _cfg()
        cfg.reporting.fail_on_incomplete = True
        cfg.reporting.fail_on_new_severity = "none"
        save_state(
            repo / cfg.state.path,
            StateFile(
                pending_batch=PendingBatch(
                    batch_id="msgbatch_done",
                    commit_sha="abc1234",
                    submitted_at=_now_iso(),
                )
            ),
        )
        with patch("moral.batch.get_client", return_value=object()), patch(
            "moral.commands.get_batch_status", return_value=MagicStatus("ended")
        ), patch(
            "moral.commands.collect_batch_results",
            return_value=(
                [
                    PassResult(
                        pass_id="auth_access",
                        kind="discovery",
                        incomplete=True,
                        incomplete_reason="refusal",
                    )
                ],
                RunUsage(),
            ),
        ):
            rc = cmd_collect(repo, cfg)
        assert rc == 1
