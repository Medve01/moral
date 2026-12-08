"""Report generation sections and retention."""

from __future__ import annotations

from pathlib import Path

from moral.config import MoralConfig
from moral.reconcile import ReconcileResult, reconcile
from moral.report import render_report, write_reports
from moral.schemas import PassResult, RunUsage, StateFile, VerifyVerdict
from tests.conftest import make_finding, make_record


def test_report_contains_required_sections():
    cfg = MoralConfig()
    cfg.reporting.min_confidence = "low"
    f_new = make_finding(title="Brand new", file_path="new.py", symbol_name="n")
    f_open = make_finding(title="Still open", file_path="old.py", symbol_name="o")
    f_res = make_finding(title="Was open", file_path="fix.py", symbol_name="f")
    f_acc = make_finding(title="Accepted", file_path="acc.py", symbol_name="a")
    f_reg = make_finding(title="Came back", file_path="reg.py", symbol_name="r")

    state = StateFile(
        findings={
            "SEC-010": make_record("SEC-010", "open", f_open),
            "SEC-011": make_record("SEC-011", "open", f_res),
            "SEC-012": make_record("SEC-012", "accepted_risk", f_acc),
            "SEC-013": make_record("SEC-013", "resolved", f_reg),
        }
    )
    discovery = PassResult(
        pass_id="auth_access",
        kind="discovery",
        findings=[f_new, f_open, f_reg],
    )
    verify = PassResult(
        pass_id="verify_open_0",
        kind="verify",
        verdicts=[
            VerifyVerdict(id="SEC-010", verdict="still_open"),
            VerifyVerdict(id="SEC-011", verdict="resolved", resolution_evidence="patched"),
        ],
    )
    # Also an incomplete pass
    bad = PassResult(
        pass_id="injection_input",
        kind="discovery",
        incomplete=True,
        incomplete_reason="refusal",
    )
    rr = reconcile(state, [discovery, verify, bad], cfg, "deadbeef", now="2026-12-08T12:00:00Z")
    md = render_report(
        repo_name="demo",
        commit_sha="deadbeef",
        completed_at="2026-12-08T12:00:00Z",
        model=cfg.model,
        reconcile_result=rr,
        usage=RunUsage(input_tokens=10, output_tokens=5, estimated_cost_usd=0.01),
        config=cfg,
    )
    for section in [
        "# moral security review",
        "## Summary",
        "## New Findings",
        "## Regressions",
        "## Resolved Findings",
        "## Persisting Open",
        "## Needs Human",
        "## Accepted Risk",
        "## Errors / Incomplete",
        "Brand new",
        "Came back",
        "patched",
        "Accepted",
        "refusal",
        "deadbeef",
        "claude-fable-5-2",
    ]:
        assert section in md, f"missing section/content: {section}"


def test_write_reports_latest_and_dated(tmp_path: Path):
    out = tmp_path / "reports"
    path = write_reports("# hi\n", out, "abcdef0", "2026-12-08T00:00:00Z", retention_days=90)
    assert path.name == "2026-12-08-abcdef0.md"
    assert (out / "LATEST.md").read_text(encoding="utf-8") == "# hi\n"
    assert path.read_text(encoding="utf-8") == "# hi\n"


def test_report_retention_keeps_latest(tmp_path: Path):
    out = tmp_path / "reports"
    out.mkdir()
    old = out / "2020-01-01-aaaaaaa.md"
    old.write_text("old\n", encoding="utf-8")
    write_reports("# new\n", out, "bbbbbbb", "2026-12-08T00:00:00Z", retention_days=30)
    assert not old.exists()
    assert (out / "LATEST.md").exists()


def test_empty_buckets_render_none():
    rr = ReconcileResult(state=StateFile())
    md = render_report(
        repo_name="empty",
        commit_sha="0",
        completed_at="2026-12-08T00:00:00Z",
        model="claude-fable-5-2",
        reconcile_result=rr,
        usage=RunUsage(),
        config=MoralConfig(),
    )
    assert md.count("_None._") >= 5
