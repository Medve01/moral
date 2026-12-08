"""Reconciliation golden cases (specs §7)."""

from moral.config import MoralConfig
from moral.fingerprint import compute_fingerprint
from moral.reconcile import dedupe_discovery, reconcile, should_fail
from moral.schemas import (
    DiscoveryFinding,
    FindingData,
    FindingRecord,
    PassResult,
    StateFile,
    VerifyVerdict,
)


def _finding(
    *,
    title="t",
    category="auth_access",
    cwe="CWE-639",
    severity="high",
    confidence="high",
    file_path="src/a.ts",
    line_range="10-20",
    symbol_name="fn",
    description="d",
    remediation="r",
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


def _record(fid: str, status: str, df: DiscoveryFinding, fp: str | None = None) -> FindingRecord:
    fp = fp or compute_fingerprint(df.category, df.cwe, df.file_path, df.symbol_name)
    data = FindingData(
        id=fid,
        fingerprint=fp,
        title=df.title,
        category=df.category,
        cwe=df.cwe,
        severity=df.severity,
        confidence=df.confidence,
        file_path=df.file_path,
        line_range=df.line_range,
        symbol_name=df.symbol_name,
        description=df.description,
        remediation=df.remediation,
    )
    return FindingRecord(
        status=status,  # type: ignore[arg-type]
        first_seen_at="2026-11-01T00:00:00Z",
        first_seen_commit="aaa",
        last_seen_at="2026-11-01T00:00:00Z",
        last_seen_commit="aaa",
        fingerprint=fp,
        data=data,
        resolved_at="2026-11-15T00:00:00Z" if status == "resolved" else None,
        resolved_commit="bbb" if status == "resolved" else None,
        accepted_risk_reason="ok" if status == "accepted_risk" else None,
    )


def test_is_new_becomes_open_same_run():
    state = StateFile()
    df = _finding()
    pr = PassResult(pass_id="auth_access", kind="discovery", findings=[df])
    rr = reconcile(state, [pr], MoralConfig(), "ccc", now="2026-12-08T00:00:00Z")
    assert rr.counts.new == 1
    new = [c for c in rr.classified if c.is_new][0]
    assert rr.state.findings[new.finding_id].status == "open"
    assert new.finding_id.startswith("SEC-")


def test_persisting_open():
    df = _finding()
    fp = compute_fingerprint(df.category, df.cwe, df.file_path, df.symbol_name)
    state = StateFile(findings={"SEC-001": _record("SEC-001", "open", df, fp)})
    pr = PassResult(pass_id="auth_access", kind="discovery", findings=[df])
    # also still_open verify
    vr = PassResult(
        pass_id="verify_open_0",
        kind="verify",
        verdicts=[VerifyVerdict(id="SEC-001", verdict="still_open")],
    )
    rr = reconcile(state, [pr, vr], MoralConfig(), "ccc")
    assert rr.counts.new == 0
    assert rr.counts.open_persisting == 1
    assert state.findings["SEC-001"].status == "open"


def test_verify_resolve():
    df = _finding()
    fp = compute_fingerprint(df.category, df.cwe, df.file_path, df.symbol_name)
    state = StateFile(findings={"SEC-001": _record("SEC-001", "open", df, fp)})
    vr = PassResult(
        pass_id="verify_open_0",
        kind="verify",
        verdicts=[
            VerifyVerdict(id="SEC-001", verdict="resolved", resolution_evidence="fixed")
        ],
    )
    rr = reconcile(state, [vr], MoralConfig(), "ccc")
    assert state.findings["SEC-001"].status == "resolved"
    assert rr.counts.resolved == 1
    assert state.findings["SEC-001"].resolution_evidence == "fixed"


def test_regression_reopen():
    df = _finding()
    fp = compute_fingerprint(df.category, df.cwe, df.file_path, df.symbol_name)
    state = StateFile(findings={"SEC-001": _record("SEC-001", "resolved", df, fp)})
    pr = PassResult(pass_id="auth_access", kind="discovery", findings=[df])
    rr = reconcile(state, [pr], MoralConfig(), "ccc")
    assert state.findings["SEC-001"].status == "open"
    assert rr.counts.regressions == 1
    assert any(c.is_regression for c in rr.classified)


def test_accepted_risk_suppression():
    df = _finding()
    fp = compute_fingerprint(df.category, df.cwe, df.file_path, df.symbol_name)
    state = StateFile(findings={"SEC-001": _record("SEC-001", "accepted_risk", df, fp)})
    pr = PassResult(pass_id="auth_access", kind="discovery", findings=[df])
    rr = reconcile(state, [pr], MoralConfig(), "ccc")
    assert state.findings["SEC-001"].status == "accepted_risk"
    assert rr.counts.new == 0
    assert rr.counts.regressions == 0


def test_verify_resolved_but_rediscovered_needs_human():
    df = _finding()
    fp = compute_fingerprint(df.category, df.cwe, df.file_path, df.symbol_name)
    state = StateFile(findings={"SEC-001": _record("SEC-001", "open", df, fp)})
    vr = PassResult(
        pass_id="verify_open_0",
        kind="verify",
        verdicts=[VerifyVerdict(id="SEC-001", verdict="resolved", resolution_evidence="x")],
    )
    pr = PassResult(pass_id="auth_access", kind="discovery", findings=[df])
    rr = reconcile(state, [vr, pr], MoralConfig(), "ccc")
    assert state.findings["SEC-001"].status == "open"
    assert "SEC-001" in rr.needs_human_ids
    assert rr.counts.needs_human >= 1


def test_missing_verdict_not_rediscovered_needs_human():
    df = _finding()
    fp = compute_fingerprint(df.category, df.cwe, df.file_path, df.symbol_name)
    state = StateFile(findings={"SEC-001": _record("SEC-001", "open", df, fp)})
    # No verify, no discovery
    rr = reconcile(state, [], MoralConfig(), "ccc")
    assert state.findings["SEC-001"].status == "open"
    assert "SEC-001" in rr.needs_human_ids


def test_fuzzy_dedupe_overlap():
    a = _finding(title="A", symbol_name="one", line_range="10-30", severity="high")
    b = _finding(title="B", symbol_name="two", line_range="25-40", severity="medium")
    # Different symbols → different fingerprints, overlapping lines → fuzzy merge
    survivors, notes = dedupe_discovery([a, b], "medium")
    assert len(survivors) == 1
    assert survivors[0][1].severity == "high"
    assert notes


def test_fail_on_incomplete():
    state = StateFile()
    pr = PassResult(
        pass_id="auth_access",
        kind="discovery",
        incomplete=True,
        incomplete_reason="refusal",
    )
    cfg = MoralConfig()
    cfg.reporting.fail_on_incomplete = True
    cfg.reporting.fail_on_new_severity = "none"
    rr = reconcile(state, [pr], cfg, "ccc")
    fail, reason = should_fail(rr, cfg)
    assert fail
    assert "incomplete" in reason


def test_fail_on_new_severity():
    state = StateFile()
    df = _finding(severity="critical")
    pr = PassResult(pass_id="auth_access", kind="discovery", findings=[df])
    cfg = MoralConfig()
    cfg.reporting.fail_on_incomplete = False
    cfg.reporting.fail_on_new_severity = "high"
    rr = reconcile(state, [pr], cfg, "ccc")
    fail, _ = should_fail(rr, cfg)
    assert fail

    cfg.reporting.fail_on_new_severity = "none"
    fail2, _ = should_fail(rr, cfg)
    assert not fail2
