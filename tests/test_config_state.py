"""Config loading, schema_version, privacy ack, state persistence."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from moral.commands import CommandError, cmd_submit
from moral.config import CollectConfig, MoralConfig, load_config
from moral.schemas import PendingBatch, StateFile
from moral.state import StateError, load_state, next_finding_id, save_state, state_lock


class TestConfigLoading:
    def test_missing_file_returns_defaults(self, tmp_path: Path):
        cfg = load_config(tmp_path / "missing.yaml")
        assert cfg.model == "claude-fable-5-2"
        assert cfg.effort == "medium"
        assert cfg.results.destination == "local_only"
        assert cfg.privacy.acknowledge_anthropic_upload is False

    def test_load_yaml_overrides(self, tmp_path: Path):
        path = tmp_path / "moral.yaml"
        path.write_text(
            yaml.safe_dump(
                {
                    "effort": "low",
                    "privacy": {"acknowledge_anthropic_upload": True},
                    "results": {
                        "public_repo": True,
                        "destinations": ["git_orphan_branch", "ci_artifacts"],
                    },
                    "collect": {"poll_interval_seconds": 5},
                }
            ),
            encoding="utf-8",
        )
        cfg = load_config(path)
        assert cfg.effort == "low"
        assert cfg.privacy.acknowledge_anthropic_upload is True
        assert cfg.results.resolved_destinations() == ["git_orphan_branch", "ci_artifacts"]
        # floor 15s
        assert cfg.collect.poll_interval_seconds == 15

    def test_destinations_list_wins_over_singular(self):
        cfg = MoralConfig()
        cfg.results.destination = "local_only"
        cfg.results.destinations = ["ci_artifacts"]
        assert cfg.results.resolved_destinations() == ["ci_artifacts"]

    def test_encrypted_remote_forces_encrypt_flag(self):
        cfg = MoralConfig()
        cfg.results.destination = "encrypted_remote"
        cfg.results.remote.encrypt = False
        cfg2 = MoralConfig.model_validate(cfg.model_dump())
        assert cfg2.results.remote.encrypt is True

    def test_enabled_passes(self):
        cfg = MoralConfig()
        cfg.passes[0].enabled = False
        ids = [p.id for p in cfg.enabled_passes()]
        assert "auth_access" not in ids
        assert len(ids) == 3

    def test_cache_defaults_and_control(self):
        cfg = MoralConfig()
        assert cfg.cache.enabled is True
        assert cfg.cache.ttl == "1h"
        assert cfg.cache.control() == {"type": "ephemeral", "ttl": "1h"}
        cfg.cache.enabled = False
        assert cfg.cache.control() is None

    def test_cache_yaml_override(self, tmp_path: Path):
        path = tmp_path / "moral.yaml"
        path.write_text(
            yaml.safe_dump({"cache": {"enabled": False, "ttl": "5m"}}),
            encoding="utf-8",
        )
        cfg = load_config(path)
        assert cfg.cache.enabled is False
        assert cfg.cache.ttl == "5m"
        assert cfg.cache.control() is None


class TestPrivacyGate:
    def test_submit_refuses_without_ack(self, tmp_path: Path):
        (tmp_path / "a.py").write_text("x=1\n", encoding="utf-8")
        cfg = MoralConfig()
        cfg.privacy.acknowledge_anthropic_upload = False
        with pytest.raises(CommandError, match="Privacy gate") as ei:
            cmd_submit(tmp_path, cfg, dry_run=True, i_understand=False)
        assert ei.value.exit_code == 1

    def test_cli_flag_satisfies_gate(self, tmp_path: Path):
        (tmp_path / "a.py").write_text("x=1\n", encoding="utf-8")
        cfg = MoralConfig()
        cfg.privacy.acknowledge_anthropic_upload = False
        assert cmd_submit(tmp_path, cfg, dry_run=True, i_understand=True) == 0

    def test_config_ack_satisfies_gate(self, tmp_path: Path):
        (tmp_path / "a.py").write_text("x=1\n", encoding="utf-8")
        cfg = MoralConfig()
        cfg.privacy.acknowledge_anthropic_upload = True
        assert cmd_submit(tmp_path, cfg, dry_run=True) == 0


class TestStateFile:
    def test_round_trip(self, tmp_path: Path):
        path = tmp_path / ".moral" / "state.json"
        state = StateFile(
            pending_batch=PendingBatch(
                batch_id="msgbatch_1",
                commit_sha="abc",
                submitted_at="2026-12-08T00:00:00Z",
                verify_request_count=0,
                discovery_pass_ids=["auth_access"],
            )
        )
        save_state(path, state)
        loaded = load_state(path)
        assert loaded.pending_batch is not None
        assert loaded.pending_batch.batch_id == "msgbatch_1"
        assert loaded.schema_version == "1.0"

    def test_unsupported_schema_aborts(self, tmp_path: Path):
        path = tmp_path / "state.json"
        path.write_text(json.dumps({"schema_version": "9.9", "findings": {}, "runs": []}), encoding="utf-8")
        with pytest.raises(StateError, match="Unsupported"):
            load_state(path)

    def test_corrupt_json(self, tmp_path: Path):
        path = tmp_path / "state.json"
        path.write_text("{not-json", encoding="utf-8")
        with pytest.raises(StateError, match="Corrupt"):
            load_state(path)

    def test_missing_state_is_empty(self, tmp_path: Path):
        state = load_state(tmp_path / "nope.json")
        assert state.findings == {}
        assert state.pending_batch is None

    def test_runs_retention(self, tmp_path: Path):
        from moral.schemas import RunCounts, RunSummary

        path = tmp_path / "state.json"
        state = StateFile(
            runs=[
                RunSummary(
                    run_id=f"r{i}",
                    commit_sha="x",
                    completed_at=f"2026-01-{i+1:02d}T00:00:00Z",
                    counts=RunCounts(),
                )
                for i in range(5)
            ]
        )
        save_state(path, state, runs_retention=3)
        loaded = load_state(path)
        assert len(loaded.runs) == 3
        assert loaded.runs[0].run_id == "r2"

    def test_next_finding_id(self):
        state = StateFile()
        assert next_finding_id(state) == "SEC-001"
        from tests.conftest import make_record

        state.findings["SEC-007"] = make_record("SEC-007", "open")
        assert next_finding_id(state) == "SEC-008"

    def test_state_lock_exclusive(self, tmp_path: Path):
        path = tmp_path / "state.json"
        with state_lock(path):
            # nested lock on same process would block forever with LOCK_EX non-blocking absent;
            # just ensure context manager works
            save_state(path, StateFile())
        assert path.exists()


class TestCollectConfigFloor:
    def test_poll_floor(self):
        c = CollectConfig(poll_interval_seconds=1)
        assert c.poll_interval_seconds == 15
