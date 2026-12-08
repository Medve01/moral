"""Markdown report generation (§8)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from moral.config import MoralConfig
from moral.reconcile import ReconcileResult
from moral.schemas import FindingRecord, RunUsage, SEVERITY_ORDER


def _age_days(first_seen_at: str, completed_at: str) -> int:
    try:
        a = datetime.fromisoformat(first_seen_at.replace("Z", "+00:00"))
        b = datetime.fromisoformat(completed_at.replace("Z", "+00:00"))
        return max(0, int((b - a).total_seconds() // 86400))
    except ValueError:
        return 0


def _age_runs(first_seen_at: str, runs: list) -> int:
    return sum(1 for r in runs if getattr(r, "completed_at", "") >= first_seen_at)


def _sev_sort_key(rec: FindingRecord) -> int:
    return -SEVERITY_ORDER.get(rec.data.severity, 0)


def render_report(
    *,
    repo_name: str,
    commit_sha: str,
    completed_at: str,
    model: str,
    reconcile_result: ReconcileResult,
    usage: RunUsage,
    config: MoralConfig,
) -> str:
    state = reconcile_result.state
    counts = reconcile_result.counts
    classified = {c.finding_id: c for c in reconcile_result.classified}

    new_ids = [c.finding_id for c in reconcile_result.classified if c.is_new]
    regression_ids = [c.finding_id for c in reconcile_result.classified if c.is_regression]
    needs_human_ids = list(reconcile_result.needs_human_ids)
    resolved_ids = list(reconcile_result.resolved_this_run)

    lines: list[str] = []
    lines.append(f"# moral security review — {repo_name}")
    lines.append("")
    lines.append(f"- **Commit:** `{commit_sha}`")
    lines.append(f"- **Completed:** {completed_at}")
    lines.append(f"- **Model:** `{model}`")
    lines.append(
        f"- **Tokens:** in={usage.input_tokens} cache_write={usage.cache_creation_tokens} "
        f"cache_read={usage.cache_read_tokens} out={usage.output_tokens}"
    )
    lines.append(
        f"- **Estimated cost (USD):** {usage.estimated_cost_usd:.4f} "
        "(cache hits are probabilistic; treat as approximate)"
    )
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append("| Bucket | Count |")
    lines.append("| --- | ---: |")
    lines.append(f"| New | {counts.new} |")
    lines.append(f"| Regressions | {counts.regressions} |")
    lines.append(f"| Resolved | {counts.resolved} |")
    lines.append(f"| Persisting Open | {counts.open_persisting} |")
    lines.append(f"| Accepted Risk | {counts.accepted_risk} |")
    lines.append(f"| Needs Human | {counts.needs_human} |")
    lines.append("")

    def _detail(fid: str, rec: FindingRecord) -> list[str]:
        d = rec.data
        return [
            f"### {fid}: {d.title}",
            "",
            f"- **Severity:** {d.severity} | **Confidence:** {d.confidence} | **CWE:** {d.cwe}",
            f"- **Location:** `{d.file_path}`:{d.line_range or '?'} (`{d.symbol_name or ''}`)",
            f"- **Fingerprint:** `{d.fingerprint}`",
            f"- **Status:** {rec.status}",
            "",
            d.description,
            "",
            f"**Remediation:** {d.remediation}",
            "",
        ]

    lines.append("## New Findings")
    lines.append("")
    if not new_ids:
        lines.append("_None._")
        lines.append("")
    else:
        for fid in sorted(new_ids, key=lambda i: _sev_sort_key(state.findings[i])):
            lines.extend(_detail(fid, state.findings[fid]))

    lines.append("## Regressions")
    lines.append("")
    if not regression_ids:
        lines.append("_None._")
        lines.append("")
    else:
        for fid in regression_ids:
            rec = state.findings[fid]
            lines.append(f"### {fid}: {rec.data.title} (regression)")
            lines.append("")
            lines.append(f"Previously resolved; reopened this run. Severity: {rec.data.severity}.")
            lines.append("")
            lines.append(rec.data.description)
            lines.append("")

    lines.append("## Resolved Findings")
    lines.append("")
    if not resolved_ids:
        lines.append("_None._")
        lines.append("")
    else:
        for fid in resolved_ids:
            rec = state.findings[fid]
            lines.append(
                f"- **{fid}** {rec.data.title} — first seen {rec.first_seen_at}; "
                f"evidence: {rec.resolution_evidence or 'n/a'}"
            )
        lines.append("")

    lines.append("## Persisting Open")
    lines.append("")
    persisting = [
        fid
        for fid, rec in state.findings.items()
        if rec.status == "open" and fid not in new_ids and fid not in regression_ids
    ]
    if not persisting:
        lines.append("_None._")
        lines.append("")
    else:
        for fid in sorted(persisting, key=lambda i: _sev_sort_key(state.findings[i])):
            rec = state.findings[fid]
            days = _age_days(rec.first_seen_at, completed_at)
            runs = _age_runs(rec.first_seen_at, state.runs)
            flag = ""
            if fid in needs_human_ids:
                reason = classified.get(fid)
                flag = f" **[needs human]** {reason.needs_human_reason if reason else ''}"
            lines.append(
                f"- **{fid}** [{rec.data.severity}] {rec.data.title} — "
                f"`{rec.data.file_path}`:{rec.data.line_range or '?'} — "
                f"age {days}d / ~{runs} runs{flag}"
            )
        lines.append("")

    lines.append("## Needs Human")
    lines.append("")
    if not needs_human_ids:
        lines.append("_None._")
        lines.append("")
    else:
        for fid in needs_human_ids:
            rec = state.findings[fid]
            reason = classified.get(fid)
            lines.append(
                f"- **{fid}** {rec.data.title}: {reason.needs_human_reason if reason else 'review required'}"
            )
        lines.append("")

    lines.append("## Accepted Risk")
    lines.append("")
    accepted = [fid for fid, rec in state.findings.items() if rec.status == "accepted_risk"]
    if not accepted:
        lines.append("_None._")
        lines.append("")
    else:
        for fid in accepted:
            rec = state.findings[fid]
            lines.append(
                f"- **{fid}** {rec.data.title} — {rec.accepted_risk_reason or 'no reason recorded'}"
            )
        lines.append("")

    lines.append("## Errors / Incomplete")
    lines.append("")
    if not reconcile_result.incomplete_passes and not reconcile_result.fuzzy_alias_notes:
        lines.append("_None._")
        lines.append("")
    else:
        for p in reconcile_result.incomplete_passes:
            lines.append(f"- Incomplete: `{p}`")
        for n in reconcile_result.fuzzy_alias_notes:
            lines.append(f"- Note: {n}")
        lines.append("")

    return "\n".join(lines)


def write_reports(
    report_md: str,
    output_dir: str | Path,
    commit_sha: str,
    completed_at: str,
    retention_days: int,
) -> Path:
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    date = completed_at[:10]
    short = commit_sha[:7] if commit_sha else "unknown"
    dated = out / f"{date}-{short}.md"
    dated.write_text(report_md, encoding="utf-8")
    latest = out / "LATEST.md"
    latest.write_text(report_md, encoding="utf-8")

    # Retention: delete dated reports older than retention_days; keep LATEST.md
    if retention_days > 0:
        cutoff = datetime.now(timezone.utc) - timedelta(days=retention_days)
        for path in out.glob("????-??-??-*.md"):
            if path.name == "LATEST.md":
                continue
            try:
                stamp = datetime.strptime(path.name[:10], "%Y-%m-%d").replace(tzinfo=timezone.utc)
            except ValueError:
                continue
            if stamp < cutoff:
                path.unlink(missing_ok=True)
    return dated
