"""Batch request shape: model, effort, cache_control on every item."""

from moral.batch import build_batch_requests
from moral.config import MoralConfig
from moral.schemas import (
    FindingData,
    FindingRecord,
    StateFile,
)


def test_batch_requests_include_effort_and_cache():
    cfg = MoralConfig()
    cfg.effort = "medium"
    cfg.cache.ttl = "1h"
    cfg.privacy.acknowledge_anthropic_upload = True

    # One open finding → expect N discovery + 1 verify
    state = StateFile(
        findings={
            "SEC-001": FindingRecord(
                status="open",
                first_seen_at="2026-11-01T00:00:00Z",
                first_seen_commit="a",
                last_seen_at="2026-11-01T00:00:00Z",
                last_seen_commit="a",
                fingerprint="abc",
                data=FindingData(
                    id="SEC-001",
                    fingerprint="abc",
                    title="t",
                    category="auth_access",
                    cwe="CWE-1",
                    severity="high",
                    confidence="high",
                    file_path="a.py",
                    line_range="1-2",
                    symbol_name="f",
                    description="d",
                    remediation="r",
                ),
            )
        }
    )
    reqs = build_batch_requests(packed_text="===== FILE: a.py =====\nprint(1)\n", config=cfg, state=state)
    assert len(reqs) == 4 + 1  # 4 discovery + 1 verify
    for r in reqs:
        assert r.params["model"] == "claude-fable-5-2"
        assert r.params["output_config"]["effort"] == "medium"
        content = r.params["messages"][0]["content"]
        assert content[0]["cache_control"] == {"type": "ephemeral", "ttl": "1h"}


def test_no_verify_when_no_open():
    cfg = MoralConfig()
    reqs = build_batch_requests(packed_text="code", config=cfg, state=StateFile())
    assert all(r.kind == "discovery" for r in reqs)
    assert len(reqs) == 4
