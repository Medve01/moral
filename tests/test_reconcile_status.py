"""Status machine / reconcile coverage beyond the original goldens (specs §7)."""

from __future__ import annotations

from moral.config import MoralConfig
from moral.fingerprint import compute_fingerprint
from moral.reconcile import dedupe_discovery, reconcile, should_fail
from moral.schemas import PassResult, StateFile, VerifyVerdict
from tests.conftest import make_finding, make_record


def _cfg(**kwargs) -> MoralConfig:
    cfg = MoralConfig()
    cfg.reporting.min_confidence = "low"
    for k, v in kwargs.items():
        setattr(cfg.reporting, k, v) if k.startswith("fail") or k in (
            "min_confidence",
            "fail_on_new_severity",
            "fail_on_incomplete",
        ) else None
    for k, v in kwargs.items():
        if hasattr(cfg.reporting, k):
            setattr(cfg.reporting, k, v)
    return cfg


class TestStatusTransitions:
    def test_new_allocates_sequential_ids(self):
        state = StateFile()
        f1 = make_finding(file_path="a.py", symbol_name="a")
        f2 = make_finding(file_path="b.py", symbol_name="b")
        pr = PassResult(pass_id="auth_access", kind="discovery", findings=[f1, f2])
        rr = reconcile(state, [pr], _cfg(), "c1", now="2026-12-08T00:00:00Z")
        ids = sorted(rr.state.findings)
        assert ids == ["SEC-001", "SEC-002"]
        assert all(rr.state.findings[i].status == "open" for i in ids)
        assert rr.counts.new == 2

    def test_human_accept_then_discovery_ignored(self):
        f = make_finding()
        state = StateFile(findings={"SEC-001": make_record("SEC-001", "accepted_risk", f)})
        pr = PassResult(pass_id="auth_access", kind="discovery", findings=[f])
        rr = reconcile(state, [pr], _cfg(), "c2")
        assert state.findings["SEC-001"].status == "accepted_risk"
        assert rr.counts.new == 0
        assert rr.counts.regressions == 0

    def test_reopen_path_via_regression_clears_resolved_fields(self):
        f = make_finding()
        rec = make_record("SEC-001", "resolved", f)
        state = StateFile(findings={"SEC-001": rec})
        pr = PassResult(pass_id="auth_access", kind="discovery", findings=[f])
        rr = reconcile(state, [pr], _cfg(), "c3", now="2026-12-08T12:00:00Z")
        assert rec.status == "open"
        assert rec.resolved_at is None
        assert rec.resolved_commit is None
        assert rr.counts.regressions == 1
        assert any(c.is_regression and c.finding_id == "SEC-001" for c in rr.classified)

    def test_verify_still_open_refreshes_location(self):
        f = make_finding(line_range="1-5")
        state = StateFile(findings={"SEC-001": make_record("SEC-001", "open", f)})
        vr = PassResult(
            pass_id="verify_open_0",
            kind="verify",
            verdicts=[
                VerifyVerdict(
                    id="SEC-001",
                    verdict="still_open",
                    file_path="src/app.py",
                    line_range="40-50",
                )
            ],
        )
        reconcile(state, [vr], _cfg(), "c4", now="2026-12-08T01:00:00Z")
        assert state.findings["SEC-001"].data.line_range == "40-50"
        assert state.findings["SEC-001"].last_seen_commit == "c4"

    def test_verify_resolved_without_rediscovery(self):
        f = make_finding()
        state = StateFile(findings={"SEC-001": make_record("SEC-001", "open", f)})
        vr = PassResult(
            pass_id="verify_open_0",
            kind="verify",
            verdicts=[
                VerifyVerdict(id="SEC-001", verdict="resolved", resolution_evidence="fixed in PR")
            ],
        )
        rr = reconcile(state, [vr], _cfg(), "c5")
        assert state.findings["SEC-001"].status == "resolved"
        assert "SEC-001" in rr.resolved_this_run
        assert state.findings["SEC-001"].resolution_evidence == "fixed in PR"

    def test_unknown_verify_id_ignored(self):
        f = make_finding()
        state = StateFile(findings={"SEC-001": make_record("SEC-001", "open", f)})
        vr = PassResult(
            pass_id="verify_open_0",
            kind="verify",
            verdicts=[VerifyVerdict(id="SEC-999", verdict="resolved", resolution_evidence="x")],
        )
        reconcile(state, [vr], _cfg(), "c6")
        assert state.findings["SEC-001"].status == "open"

    def test_contradiction_verify_resolved_and_rediscovered(self):
        f = make_finding()
        state = StateFile(findings={"SEC-001": make_record("SEC-001", "open", f)})
        vr = PassResult(
            pass_id="verify_open_0",
            kind="verify",
            verdicts=[VerifyVerdict(id="SEC-001", verdict="resolved", resolution_evidence="x")],
        )
        pr = PassResult(pass_id="auth_access", kind="discovery", findings=[f])
        rr = reconcile(state, [vr, pr], _cfg(), "c7")
        assert state.findings["SEC-001"].status == "open"
        assert "SEC-001" in rr.needs_human_ids
        assert rr.counts.resolved == 0

    def test_missing_verdict_and_not_rediscovered_needs_human(self):
        f = make_finding()
        state = StateFile(findings={"SEC-001": make_record("SEC-001", "open", f)})
        rr = reconcile(state, [], _cfg(), "c8")
        assert "SEC-001" in rr.needs_human_ids
        assert state.findings["SEC-001"].status == "open"

    def test_missing_verdict_but_rediscovered_stays_open_no_auto_resolve(self):
        f = make_finding()
        state = StateFile(findings={"SEC-001": make_record("SEC-001", "open", f)})
        pr = PassResult(pass_id="auth_access", kind="discovery", findings=[f])
        rr = reconcile(state, [pr], _cfg(), "c9")
        assert state.findings["SEC-001"].status == "open"
        # Rediscovered → not needs_human for missing verdict
        assert "SEC-001" not in rr.needs_human_ids

    def test_still_open_not_rediscovered_persists(self):
        """Discovery non-hit is normal (partitioned passes)."""
        f = make_finding()
        state = StateFile(findings={"SEC-001": make_record("SEC-001", "open", f)})
        vr = PassResult(
            pass_id="verify_open_0",
            kind="verify",
            verdicts=[VerifyVerdict(id="SEC-001", verdict="still_open")],
        )
        rr = reconcile(state, [vr], _cfg(), "c10")
        assert state.findings["SEC-001"].status == "open"
        assert rr.counts.open_persisting == 1

    def test_low_confidence_dropped_before_classify(self):
        cfg = _cfg()
        cfg.reporting.min_confidence = "high"
        low = make_finding(confidence="low", file_path="only_low.py", symbol_name="x")
        pr = PassResult(pass_id="auth_access", kind="discovery", findings=[low])
        rr = reconcile(StateFile(), [pr], cfg, "c11")
        assert rr.counts.new == 0
        assert rr.state.findings == {}


class TestFuzzyDedupeBoundaries:
    def test_overlap_merges_keep_higher_severity(self):
        high = make_finding(
            title="A", symbol_name="one", line_range="10-30", severity="high", confidence="high"
        )
        med = make_finding(
            title="B", symbol_name="two", line_range="25-40", severity="medium", confidence="high"
        )
        survivors, notes = dedupe_discovery([high, med], "low")
        assert len(survivors) == 1
        assert survivors[0][1].severity == "high"
        assert notes

    def test_adjacent_non_overlapping_not_merged(self):
        a = make_finding(symbol_name="a", line_range="1-5", severity="high")
        b = make_finding(symbol_name="b", line_range="6-10", severity="high")
        survivors, notes = dedupe_discovery([a, b], "low")
        assert len(survivors) == 2
        assert notes == []

    def test_touching_endpoint_is_overlap(self):
        a = make_finding(symbol_name="a", line_range="1-5", severity="critical")
        b = make_finding(symbol_name="b", line_range="5-9", severity="low")
        survivors, _ = dedupe_discovery([a, b], "low")
        assert len(survivors) == 1
        assert survivors[0][1].severity == "critical"

    def test_same_path_different_cwe_not_fuzzy_merged(self):
        a = make_finding(symbol_name="a", cwe="CWE-79", line_range="1-20")
        b = make_finding(symbol_name="b", cwe="CWE-89", line_range="1-20")
        survivors, _ = dedupe_discovery([a, b], "low")
        assert len(survivors) == 2

    def test_same_fingerprint_keeps_highest_severity(self):
        low = make_finding(severity="low", confidence="high", title="low")
        high = make_finding(severity="critical", confidence="medium", title="crit")
        # identical identity fields → same fp
        survivors, _ = dedupe_discovery([low, high], "low")
        assert len(survivors) == 1
        assert survivors[0][1].severity == "critical"

    def test_fuzzy_does_not_create_second_state_entry(self):
        """After fuzzy merge, reconcile should add at most one finding."""
        a = make_finding(symbol_name="alpha", line_range="10-20", severity="high")
        b = make_finding(symbol_name="beta", line_range="15-25", severity="low")
        pr = PassResult(pass_id="auth_access", kind="discovery", findings=[a, b])
        rr = reconcile(StateFile(), [pr], _cfg(), "c12")
        assert rr.counts.new == 1
        assert len(rr.state.findings) == 1


class TestFailOn:
    def test_fail_on_incomplete_only(self):
        cfg = _cfg(fail_on_incomplete=True, fail_on_new_severity="none")
        pr = PassResult(
            pass_id="auth_access", kind="discovery", incomplete=True, incomplete_reason="refusal"
        )
        rr = reconcile(StateFile(), [pr], cfg, "c")
        fail, reason = should_fail(rr, cfg)
        assert fail and "incomplete" in reason

    def test_fail_on_new_severity_threshold(self):
        cfg = _cfg(fail_on_incomplete=False, fail_on_new_severity="high")
        pr = PassResult(
            pass_id="auth_access",
            kind="discovery",
            findings=[make_finding(severity="medium", file_path="m.py")],
        )
        rr = reconcile(StateFile(), [pr], cfg, "c")
        fail, _ = should_fail(rr, cfg)
        assert not fail

        pr2 = PassResult(
            pass_id="auth_access",
            kind="discovery",
            findings=[make_finding(severity="high", file_path="h.py", symbol_name="h")],
        )
        rr2 = reconcile(StateFile(), [pr2], cfg, "c")
        fail2, _ = should_fail(rr2, cfg)
        assert fail2

    def test_fail_on_none_severity(self):
        cfg = _cfg(fail_on_incomplete=False, fail_on_new_severity="none")
        pr = PassResult(
            pass_id="auth_access",
            kind="discovery",
            findings=[make_finding(severity="critical")],
        )
        rr = reconcile(StateFile(), [pr], cfg, "c")
        fail, _ = should_fail(rr, cfg)
        assert not fail

    def test_persisting_open_does_not_trigger_fail_on_new(self):
        cfg = _cfg(fail_on_incomplete=False, fail_on_new_severity="low")
        f = make_finding(severity="critical")
        state = StateFile(findings={"SEC-001": make_record("SEC-001", "open", f)})
        pr = PassResult(pass_id="auth_access", kind="discovery", findings=[f])
        rr = reconcile(state, [pr], cfg, "c")
        fail, _ = should_fail(rr, cfg)
        assert not fail
