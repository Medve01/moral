"""Mocked wait/poll loop for collect --wait and moral run."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import pytest

from moral.batch import BatchWaitAborted, wait_for_batch
from moral.commands import CommandError, cmd_collect, cmd_run
from moral.config import MoralConfig
from moral.schemas import PassResult, PendingBatch, RunUsage, StateFile
from moral.state import load_state, save_state
from tests.conftest import FakeAnthropicClient, make_finding
from tests.test_submit_collect import MagicStatus


def _cfg() -> MoralConfig:
    cfg = MoralConfig()
    cfg.privacy.acknowledge_anthropic_upload = True
    cfg.results.destination = "local_only"
    cfg.reporting.fail_on_incomplete = False
    cfg.reporting.fail_on_new_severity = "none"
    cfg.collect.poll_interval_seconds = 15
    cfg.collect.timeout_seconds = 120
    cfg.collect.max_pending_age_hours = 24
    return cfg


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _pending(batch_id: str = "msgbatch_w", *, hours_ago: float = 0.0) -> PendingBatch:
    submitted = datetime.now(timezone.utc) - timedelta(hours=hours_ago)
    return PendingBatch(
        batch_id=batch_id,
        commit_sha="abc1234",
        submitted_at=submitted.strftime("%Y-%m-%dT%H:%M:%SZ"),
        discovery_pass_ids=["auth_access"],
    )


class TestWaitForBatch:
    def test_polls_until_ended_uses_interval(self):
        statuses = ["in_progress", "in_progress", "ended"]
        idx = {"n": 0}
        sleeps: list[float] = []
        polls: list[dict] = []

        def retrieve(_batch_id: str, **_kwargs):
            i = min(idx["n"], len(statuses) - 1)
            idx["n"] += 1
            return MagicStatus(statuses[i])

        # Plenty of monotonic samples for start/elapsed/deadline checks.
        clock = iter([float(i) for i in range(0, 200, 5)])

        with patch("moral.batch.get_batch_status", side_effect=retrieve), patch(
            "moral.batch.time.sleep", side_effect=lambda s: sleeps.append(s)
        ), patch("moral.batch.time.monotonic", side_effect=lambda: next(clock)):
            batch = wait_for_batch(
                "msgbatch_w",
                poll_interval=15,
                timeout=120,
                client=object(),
                on_poll=lambda _b, info: polls.append(info),
            )

        assert batch.processing_status == "ended"
        assert idx["n"] == 3
        assert sleeps == [15, 15]
        assert [p["status"] for p in polls] == ["in_progress", "in_progress", "ended"]
        assert polls[0]["poll_interval"] == 15

    def test_timeout_raises(self):
        with patch(
            "moral.batch.get_batch_status", return_value=MagicStatus("in_progress")
        ), patch("moral.batch.time.sleep"), patch(
            "moral.batch.time.monotonic", side_effect=[0.0, 0.0, 50.0, 50.0, 100.0]
        ):
            with pytest.raises(TimeoutError, match="not ended within 50s"):
                wait_for_batch(
                    "msgbatch_w",
                    poll_interval=15,
                    timeout=50,
                    client=object(),
                )

    def test_should_abort_raises_batch_wait_aborted(self):
        calls = {"n": 0}

        def abort() -> str | None:
            calls["n"] += 1
            if calls["n"] >= 2:
                return "pending batch too old"
            return None

        with patch(
            "moral.batch.get_batch_status", return_value=MagicStatus("in_progress")
        ), patch("moral.batch.time.sleep"), patch(
            "moral.batch.time.monotonic", side_effect=[0.0, 0.0, 1.0, 1.0, 2.0]
        ):
            with pytest.raises(BatchWaitAborted, match="too old"):
                wait_for_batch(
                    "msgbatch_w",
                    poll_interval=15,
                    timeout=120,
                    client=object(),
                    should_abort=abort,
                )

    def test_on_poll_one_arg_still_supported(self):
        seen: list[str] = []
        with patch(
            "moral.batch.get_batch_status", return_value=MagicStatus("ended")
        ), patch("moral.batch.time.monotonic", return_value=0.0):
            wait_for_batch(
                "msgbatch_w",
                poll_interval=15,
                timeout=10,
                client=object(),
                on_poll=lambda b: seen.append(b.processing_status),
            )
        assert seen == ["ended"]


class TestCollectWait:
    def test_collect_wait_polls_then_reconciles(self, repo: Path, api_key, capsys):
        cfg = _cfg()
        save_state(repo / cfg.state.path, StateFile(pending_batch=_pending()))
        f = make_finding()
        statuses = iter([MagicStatus("in_progress"), MagicStatus("ended")])
        sleeps: list[float] = []

        with patch("moral.batch.get_client", return_value=object()), patch(
            "moral.batch.get_batch_status", side_effect=lambda *a, **k: next(statuses)
        ), patch(
            "moral.commands.collect_batch_results",
            return_value=(
                [PassResult(pass_id="auth_access", kind="discovery", findings=[f])],
                RunUsage(input_tokens=1, output_tokens=1),
            ),
        ), patch("moral.batch.time.sleep", side_effect=lambda s: sleeps.append(s)), patch(
            "moral.batch.time.monotonic", side_effect=[0.0, 0.0, 15.0, 15.0, 30.0]
        ):
            rc = cmd_collect(repo, cfg, wait=True, timeout=120)

        assert rc == 0
        assert sleeps == [15]  # config poll_interval_seconds
        out = capsys.readouterr().out
        assert "poll every 15s" in out
        assert "status=in_progress" in out
        assert "status=ended" in out or "ended — reconciling" in out
        loaded = load_state(repo / cfg.state.path)
        assert loaded.pending_batch is None
        assert loaded.findings
        assert (repo / cfg.reporting.output_dir / "LATEST.md").exists()

    def test_collect_wait_max_age_during_poll_clears_pending(self, repo: Path, api_key, capsys):
        cfg = _cfg()
        cfg.collect.max_pending_age_hours = 1
        save_state(repo / cfg.state.path, StateFile(pending_batch=_pending(hours_ago=0.1)))
        # Pre-wait age check under limit; later should_abort / clear path over limit.
        age_values = [0.1, 0.1, 1.5, 1.5]

        def fake_age(_pending, now=None):
            return age_values.pop(0) if age_values else 1.5

        with patch("moral.batch.get_client", return_value=object()), patch(
            "moral.batch.get_batch_status", return_value=MagicStatus("in_progress")
        ), patch("moral.batch.time.sleep"), patch(
            "moral.batch.time.monotonic", side_effect=[0.0, 0.0, 1.0, 1.0, 2.0, 2.0]
        ), patch("moral.commands.pending_age_hours", side_effect=fake_age):
            rc = cmd_collect(repo, cfg, wait=True, timeout=120)

        assert rc == 1
        assert load_state(repo / cfg.state.path).pending_batch is None
        assert "older than" in capsys.readouterr().err.lower()

    def test_collect_wait_timeout_exit_1(self, repo: Path, api_key):
        cfg = _cfg()
        save_state(repo / cfg.state.path, StateFile(pending_batch=_pending()))
        with patch("moral.batch.get_client", return_value=object()), patch(
            "moral.batch.get_batch_status", return_value=MagicStatus("in_progress")
        ), patch("moral.batch.time.sleep"), patch(
            "moral.batch.time.monotonic", side_effect=[0.0, 0.0, 10.0]
        ):
            with pytest.raises(CommandError, match="not ended within") as ei:
                cmd_collect(repo, cfg, wait=True, timeout=5)
        assert ei.value.exit_code == 1
        assert load_state(repo / cfg.state.path).pending_batch is not None


class TestRunBlocking:
    def test_run_submits_waits_reconciles(self, repo: Path, api_key, capsys):
        cfg = _cfg()
        for p in cfg.passes:
            p.enabled = p.id == "auth_access"
        finding = make_finding()

        with patch("moral.commands.submit_batch", return_value="msgbatch_run"), patch(
            "moral.batch.get_client", return_value=object()
        ), patch(
            "moral.batch.get_batch_status",
            side_effect=[MagicStatus("in_progress"), MagicStatus("ended")],
        ), patch(
            "moral.commands.collect_batch_results",
            return_value=(
                [PassResult(pass_id="auth_access", kind="discovery", findings=[finding])],
                RunUsage(),
            ),
        ), patch("moral.batch.time.sleep"), patch(
            "moral.batch.time.monotonic",
            side_effect=[float(i) for i in range(0, 100, 5)],
        ):
            rc = cmd_run(repo, cfg, timeout=120)

        assert rc == 0
        out = capsys.readouterr().out
        assert "submit + wait for results" in out
        assert "poll every 15s" in out
        state = load_state(repo / cfg.state.path)
        assert state.pending_batch is None
        assert state.findings
        assert state.runs

    def test_run_fail_on_new_severity(self, repo: Path, api_key):
        cfg = _cfg()
        cfg.reporting.fail_on_new_severity = "high"
        for p in cfg.passes:
            p.enabled = p.id == "auth_access"
        finding = make_finding(severity="critical")

        with patch("moral.commands.submit_batch", return_value="msgbatch_run"), patch(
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
            rc = cmd_run(repo, cfg, timeout=60)

        assert rc == 1
