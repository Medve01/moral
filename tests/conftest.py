"""Shared fixtures and factories for moral tests (hermetic; no network)."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest
import yaml

from moral.config import MoralConfig
from moral.fingerprint import compute_fingerprint
from moral.schemas import (
    DiscoveryFinding,
    FindingData,
    FindingRecord,
    PendingBatch,
    StateFile,
)
from moral.state import save_state


@pytest.fixture
def moral_config() -> MoralConfig:
    cfg = MoralConfig()
    cfg.privacy.acknowledge_anthropic_upload = True
    cfg.results.destination = "local_only"
    cfg.results.public_repo = False
    cfg.reporting.fail_on_incomplete = False
    cfg.reporting.fail_on_new_severity = "none"
    return cfg


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """Minimal git repo with a couple of source files."""
    root = tmp_path / "repo"
    root.mkdir()
    (root / "src").mkdir()
    (root / "src" / "app.py").write_text(
        "def get_user(id):\n    return db.fetch(id)\n",
        encoding="utf-8",
    )
    (root / "src" / "auth.py").write_text(
        "def check(user):\n    return True\n",
        encoding="utf-8",
    )
    (root / "README.md").write_text("# demo\n", encoding="utf-8")
    subprocess.run(["git", "init"], cwd=root, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=root, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=root, check=True, capture_output=True)
    subprocess.run(["git", "add", "-A"], cwd=root, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=root, check=True, capture_output=True)
    return root


@pytest.fixture
def repo_with_config(repo: Path, moral_config: MoralConfig) -> Path:
    data = moral_config.model_dump(mode="json")
    (repo / "moral.yaml").write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return repo


def make_finding(
    *,
    title: str = "Missing ownership check",
    category: str = "auth_access",
    cwe: str = "CWE-639",
    severity: str = "high",
    confidence: str = "high",
    file_path: str = "src/app.py",
    line_range: str = "1-10",
    symbol_name: str | None = "get_user",
    description: str = "No ownership check.",
    remediation: str = "Verify ownership.",
) -> DiscoveryFinding:
    return DiscoveryFinding(
        title=title,
        category=category,
        cwe=cwe,
        severity=severity,  # type: ignore[arg-type]
        confidence=confidence,  # type: ignore[arg-type]
        file_path=file_path,
        line_range=line_range,
        symbol_name=symbol_name,
        description=description,
        remediation=remediation,
    )


def make_record(
    fid: str,
    status: str,
    finding: DiscoveryFinding | None = None,
    *,
    fingerprint: str | None = None,
    accepted_risk_reason: str | None = None,
) -> FindingRecord:
    finding = finding or make_finding()
    fp = fingerprint or compute_fingerprint(
        finding.category, finding.cwe, finding.file_path, finding.symbol_name
    )
    data = FindingData(
        id=fid,
        fingerprint=fp,
        title=finding.title,
        category=finding.category,
        cwe=finding.cwe,
        severity=finding.severity,
        confidence=finding.confidence,
        file_path=finding.file_path,
        line_range=finding.line_range,
        symbol_name=finding.symbol_name,
        description=finding.description,
        remediation=finding.remediation,
    )
    return FindingRecord(
        status=status,  # type: ignore[arg-type]
        first_seen_at="2026-11-01T00:00:00Z",
        first_seen_commit="aaa1111",
        last_seen_at="2026-11-01T00:00:00Z",
        last_seen_commit="aaa1111",
        fingerprint=fp,
        data=data,
        resolved_at="2026-11-15T00:00:00Z" if status == "resolved" else None,
        resolved_commit="bbb2222" if status == "resolved" else None,
        accepted_risk_reason=accepted_risk_reason
        if accepted_risk_reason is not None
        else ("accepted" if status == "accepted_risk" else None),
    )


def discovery_json(findings: list[dict[str, Any]] | list[DiscoveryFinding]) -> str:
    out = []
    for f in findings:
        if isinstance(f, DiscoveryFinding):
            out.append(f.model_dump(mode="json"))
        else:
            out.append(f)
    return json.dumps({"findings": out})


def verify_json(verdicts: list[dict[str, Any]]) -> str:
    return json.dumps({"verdicts": verdicts})


class FakeBatchMessage:
    def __init__(self, text: str, stop_reason: str = "end_turn", usage: dict | None = None):
        self.content = [{"type": "text", "text": text}]
        self.stop_reason = stop_reason
        self.usage = usage or {
            "input_tokens": 100,
            "output_tokens": 50,
            "cache_creation_input_tokens": 80,
            "cache_read_input_tokens": 20,
        }


class FakeBatchResultItem:
    def __init__(self, custom_id: str, message: FakeBatchMessage | None, rtype: str = "succeeded"):
        self.custom_id = custom_id
        self.result = MagicMock()
        self.result.type = rtype
        self.result.message = message


class FakeAnthropicClient:
    """In-memory Anthropic Message Batches stand-in."""

    def __init__(self):
        self.submitted: list[Any] = []
        self.batches: dict[str, dict[str, Any]] = {}
        self._seq = 0
        self.messages = MagicMock()
        self.messages.batches = MagicMock()
        self.messages.batches.create = self._create
        self.messages.batches.retrieve = self._retrieve
        self.messages.batches.results = self._results
        self.default_results: list[FakeBatchResultItem] = []
        self.status_by_id: dict[str, str] = {}

    def _create(self, requests: list[dict]) -> MagicMock:
        self._seq += 1
        batch_id = f"msgbatch_test_{self._seq:03d}"
        self.submitted.append(requests)
        self.batches[batch_id] = {"requests": requests, "status": "ended"}
        self.status_by_id.setdefault(batch_id, "ended")
        out = MagicMock()
        out.id = batch_id
        return out

    def _retrieve(self, batch_id: str) -> MagicMock:
        out = MagicMock()
        out.id = batch_id
        out.processing_status = self.status_by_id.get(batch_id, "ended")
        return out

    def _results(self, batch_id: str):
        if batch_id in self.batches and self.default_results:
            return list(self.default_results)
        # Auto-build empty discovery results from submitted custom_ids
        reqs = self.batches.get(batch_id, {}).get("requests", [])
        items = []
        for r in reqs:
            cid = r["custom_id"]
            if cid.startswith("verify:"):
                text = verify_json([])
            else:
                text = discovery_json([])
            items.append(FakeBatchResultItem(cid, FakeBatchMessage(text)))
        return items


@pytest.fixture
def fake_anthropic() -> FakeAnthropicClient:
    return FakeAnthropicClient()


@pytest.fixture
def no_api_key(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_BASE_URL", raising=False)


@pytest.fixture
def api_key(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test-not-real")
