"""Pydantic models for discovery/verify envelopes and persisted state."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator


Severity = Literal["critical", "high", "medium", "low"]
Confidence = Literal["high", "medium", "low"]
FindingStatus = Literal["open", "resolved", "accepted_risk"]
Verdict = Literal["still_open", "resolved"]


SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1}
CONFIDENCE_ORDER = {"high": 3, "medium": 2, "low": 1}


class DiscoveryFinding(BaseModel):
    title: str
    category: str
    cwe: str = "CWE-0"
    severity: Severity
    confidence: Confidence
    file_path: str
    line_range: str | None = None
    symbol_name: str | None = None
    description: str
    remediation: str


class DiscoveryEnvelope(BaseModel):
    findings: list[DiscoveryFinding] = Field(default_factory=list)


class VerifyVerdict(BaseModel):
    id: str
    verdict: Verdict
    file_path: str | None = None
    line_range: str | None = None
    resolution_evidence: str | None = None


class VerifyEnvelope(BaseModel):
    verdicts: list[VerifyVerdict] = Field(default_factory=list)


class FindingData(BaseModel):
    id: str
    fingerprint: str
    title: str
    category: str
    cwe: str
    severity: Severity
    confidence: Confidence
    file_path: str
    line_range: str | None = None
    symbol_name: str | None = None
    description: str
    remediation: str


class FindingRecord(BaseModel):
    status: FindingStatus
    first_seen_at: str
    first_seen_commit: str
    last_seen_at: str
    last_seen_commit: str
    resolved_at: str | None = None
    resolved_commit: str | None = None
    resolution_evidence: str | None = None
    accepted_risk_reason: str | None = None
    fingerprint: str
    data: FindingData


class PendingBatch(BaseModel):
    batch_id: str
    commit_sha: str
    submitted_at: str
    verify_request_count: int = 0
    discovery_pass_ids: list[str] = Field(default_factory=list)


class RunUsage(BaseModel):
    input_tokens: int = 0
    cache_creation_tokens: int = 0
    cache_read_tokens: int = 0
    output_tokens: int = 0
    estimated_cost_usd: float = 0.0


class RunCounts(BaseModel):
    new: int = 0
    open_persisting: int = 0
    resolved: int = 0
    accepted_risk: int = 0
    regressions: int = 0
    needs_human: int = 0


class RunSummary(BaseModel):
    run_id: str
    commit_sha: str
    batch_id: str | None = None
    completed_at: str
    counts: RunCounts = Field(default_factory=RunCounts)
    incomplete_passes: list[str] = Field(default_factory=list)
    usage: RunUsage = Field(default_factory=RunUsage)


class StateFile(BaseModel):
    schema_version: Literal["1.0"] = "1.0"
    pending_batch: PendingBatch | None = None
    findings: dict[str, FindingRecord] = Field(default_factory=dict)
    runs: list[RunSummary] = Field(default_factory=list)

    @field_validator("schema_version")
    @classmethod
    def _check_version(cls, v: str) -> str:
        if v != "1.0":
            raise ValueError(f"Unsupported state schema_version={v!r}; only '1.0' is supported")
        return v


class PassResult(BaseModel):
    """Internal: one discovery or verify pass outcome after collect."""

    pass_id: str
    kind: Literal["discovery", "verify"]
    incomplete: bool = False
    incomplete_reason: str | None = None
    raw_text: str | None = None
    findings: list[DiscoveryFinding] = Field(default_factory=list)
    verdicts: list[VerifyVerdict] = Field(default_factory=list)
    usage: dict[str, Any] = Field(default_factory=dict)


def utc_now_iso() -> str:
    from datetime import timezone

    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
