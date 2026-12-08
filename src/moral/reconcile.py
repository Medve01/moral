"""Reconciliation: verify verdicts, discovery dedupe, classify against state."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

from moral.config import MoralConfig
from moral.fingerprint import (
    compute_fingerprint,
    line_ranges_overlap,
    normalize_cwe,
    normalize_file_path,
    normalize_symbol,
)
from moral.schemas import (
    CONFIDENCE_ORDER,
    SEVERITY_ORDER,
    DiscoveryFinding,
    FindingData,
    FindingRecord,
    PassResult,
    RunCounts,
    StateFile,
    VerifyVerdict,
    utc_now_iso,
)
from moral.state import next_finding_id


Confidence = Literal["high", "medium", "low"]


@dataclass
class ClassifiedFinding:
    finding_id: str
    fingerprint: str
    is_new: bool = False
    is_regression: bool = False
    needs_human: bool = False
    needs_human_reason: str | None = None
    discovery: DiscoveryFinding | None = None


@dataclass
class ReconcileResult:
    state: StateFile
    counts: RunCounts = field(default_factory=RunCounts)
    classified: list[ClassifiedFinding] = field(default_factory=list)
    incomplete_passes: list[str] = field(default_factory=list)
    fuzzy_alias_notes: list[str] = field(default_factory=list)
    resolved_this_run: list[str] = field(default_factory=list)
    needs_human_ids: list[str] = field(default_factory=list)


def _confidence_ok(conf: Confidence, minimum: Confidence) -> bool:
    return CONFIDENCE_ORDER[conf] >= CONFIDENCE_ORDER[minimum]


def _sev_key(f: DiscoveryFinding) -> tuple[int, int]:
    return (SEVERITY_ORDER[f.severity], CONFIDENCE_ORDER[f.confidence])


def _fingerprint_for(f: DiscoveryFinding) -> str:
    return compute_fingerprint(f.category, f.cwe, f.file_path, f.symbol_name)


def _normalize_finding(f: DiscoveryFinding) -> DiscoveryFinding:
    return f.model_copy(
        update={
            "cwe": normalize_cwe(f.cwe),
            "file_path": normalize_file_path(f.file_path),
            "symbol_name": normalize_symbol(f.symbol_name) or None,
        }
    )


def dedupe_discovery(
    findings: list[DiscoveryFinding],
    min_confidence: Confidence,
) -> tuple[list[tuple[str, DiscoveryFinding]], list[str]]:
    """
    Filter by confidence, compute fingerprints, primary+fuzzy dedupe.
    Returns (list of (fingerprint, finding), fuzzy alias notes).
    """
    notes: list[str] = []
    filtered: list[DiscoveryFinding] = []
    for f in findings:
        try:
            nf = _normalize_finding(f)
            if not nf.file_path:
                continue
            if not _confidence_ok(nf.confidence, min_confidence):
                continue
            # Ensure fingerprint can be computed
            _fingerprint_for(nf)
            filtered.append(nf)
        except ValueError:
            continue

    # Primary dedupe by fingerprint
    by_fp: dict[str, DiscoveryFinding] = {}
    for f in filtered:
        fp = _fingerprint_for(f)
        if fp not in by_fp or _sev_key(f) > _sev_key(by_fp[fp]):
            by_fp[fp] = f

    items = list(by_fp.items())

    # Fuzzy dedupe (greedy by severity): same path+cwe+overlapping lines
    survivors: list[tuple[str, DiscoveryFinding]] = []
    for fp, f in sorted(items, key=lambda x: _sev_key(x[1]), reverse=True):
        merged = False
        for sfp, sf in survivors:
            if (
                normalize_file_path(f.file_path) == normalize_file_path(sf.file_path)
                and normalize_cwe(f.cwe) == normalize_cwe(sf.cwe)
                and line_ranges_overlap(f.line_range, sf.line_range)
                and fp != sfp
            ):
                notes.append(
                    f"fuzzy dedupe: discarded fingerprint {fp} merged into {sfp} "
                    f"({sf.file_path}:{sf.line_range})"
                )
                merged = True
                break
        if not merged:
            survivors.append((fp, f))

    return survivors, notes


def _find_by_fingerprint(state: StateFile, fingerprint: str) -> tuple[str, FindingRecord] | None:
    for fid, rec in state.findings.items():
        if rec.fingerprint == fingerprint:
            return fid, rec
    return None


def _fuzzy_match_state(
    state: StateFile,
    finding: DiscoveryFinding,
    fingerprint: str,
) -> tuple[str, FindingRecord] | None:
    """Fuzzy against open/accepted/resolved when fingerprints differ."""
    path = normalize_file_path(finding.file_path)
    cwe = normalize_cwe(finding.cwe)
    for fid, rec in state.findings.items():
        if rec.fingerprint == fingerprint:
            continue
        d = rec.data
        if (
            normalize_file_path(d.file_path) == path
            and normalize_cwe(d.cwe) == cwe
            and line_ranges_overlap(d.line_range, finding.line_range)
        ):
            return fid, rec
    return None


def apply_verdicts(
    state: StateFile,
    verdicts: list[VerifyVerdict],
    commit_sha: str,
    now: str,
) -> tuple[set[str], set[str], set[str]]:
    """
    Apply verify verdicts to open findings.
    Returns (resolved_ids, still_open_ids, missing_verdict_open_ids).
    """
    by_id = {v.id: v for v in verdicts}
    resolved_ids: set[str] = set()
    still_open_ids: set[str] = set()
    open_ids = {fid for fid, rec in state.findings.items() if rec.status == "open"}

    for fid in list(open_ids):
        v = by_id.get(fid)
        if v is None:
            continue
        rec = state.findings[fid]
        if v.verdict == "resolved":
            rec.status = "resolved"
            rec.resolved_at = now
            rec.resolved_commit = commit_sha
            rec.resolution_evidence = v.resolution_evidence
            resolved_ids.add(fid)
        elif v.verdict == "still_open":
            rec.last_seen_at = now
            rec.last_seen_commit = commit_sha
            if v.file_path:
                rec.data.file_path = normalize_file_path(v.file_path)
            if v.line_range:
                rec.data.line_range = v.line_range
            still_open_ids.add(fid)

    missing = open_ids - resolved_ids - still_open_ids
    # Also ignore unknown ids in verdicts (already done by iterating open only)
    return resolved_ids, still_open_ids, missing


def reconcile(
    state: StateFile,
    pass_results: list[PassResult],
    config: MoralConfig,
    commit_sha: str,
    now: str | None = None,
) -> ReconcileResult:
    """
    Spec §7.3 order:
    1. Apply verification verdicts
    2. Normalize & dedupe discovery
    3. Classify against state
    """
    now = now or utc_now_iso()
    result = ReconcileResult(state=state)

    for pr in pass_results:
        if pr.incomplete:
            result.incomplete_passes.append(f"{pr.pass_id}:{pr.incomplete_reason or 'incomplete'}")

    # Collect verdicts + discovery
    all_verdicts: list[VerifyVerdict] = []
    all_discovery: list[DiscoveryFinding] = []
    for pr in pass_results:
        all_verdicts.extend(pr.verdicts)
        all_discovery.extend(pr.findings)

    resolved_ids, still_open_ids, missing_verdict_ids = apply_verdicts(
        state, all_verdicts, commit_sha, now
    )
    result.resolved_this_run = sorted(resolved_ids)

    # Track which fingerprints were rediscovered (after dedupe)
    deduped, fuzzy_notes = dedupe_discovery(
        all_discovery, config.reporting.min_confidence
    )
    result.fuzzy_alias_notes = fuzzy_notes
    rediscovered_fps: set[str] = {fp for fp, _ in deduped}
    rediscovered_by_fp = dict(deduped)

    # Conflict: verify resolved + rediscovered → needs_human, keep open
    for fid in list(resolved_ids):
        rec = state.findings[fid]
        if rec.fingerprint in rediscovered_fps:
            rec.status = "open"
            rec.resolved_at = None
            rec.resolved_commit = None
            # Keep evidence note for report
            cf = ClassifiedFinding(
                finding_id=fid,
                fingerprint=rec.fingerprint,
                needs_human=True,
                needs_human_reason="verify resolved but rediscovered by discovery",
                discovery=rediscovered_by_fp.get(rec.fingerprint),
            )
            result.classified.append(cf)
            result.needs_human_ids.append(fid)
            result.resolved_this_run = [x for x in result.resolved_this_run if x != fid]

    # Missing verdict + not rediscovered → needs_human
    for fid in missing_verdict_ids:
        rec = state.findings[fid]
        if rec.fingerprint not in rediscovered_fps:
            # Check fuzzy rediscovery
            fuzzy = False
            for fp, df in deduped:
                match = _fuzzy_match_state(state, df, fp)
                if match and match[0] == fid:
                    fuzzy = True
                    break
            if not fuzzy:
                cf = ClassifiedFinding(
                    finding_id=fid,
                    fingerprint=rec.fingerprint,
                    needs_human=True,
                    needs_human_reason="missing verify verdict and not rediscovered",
                )
                result.classified.append(cf)
                result.needs_human_ids.append(fid)

    # Classify discovery against state
    for fp, df in deduped:
        match = _find_by_fingerprint(state, fp)
        if match is None:
            match = _fuzzy_match_state(state, df, fp)

        if match is None:
            # New finding
            new_id = next_finding_id(state)
            data = FindingData(
                id=new_id,
                fingerprint=fp,
                title=df.title,
                category=df.category,
                cwe=normalize_cwe(df.cwe),
                severity=df.severity,
                confidence=df.confidence,
                file_path=normalize_file_path(df.file_path),
                line_range=df.line_range,
                symbol_name=normalize_symbol(df.symbol_name) or None,
                description=df.description,
                remediation=df.remediation,
            )
            state.findings[new_id] = FindingRecord(
                status="open",
                first_seen_at=now,
                first_seen_commit=commit_sha,
                last_seen_at=now,
                last_seen_commit=commit_sha,
                fingerprint=fp,
                data=data,
            )
            result.classified.append(
                ClassifiedFinding(finding_id=new_id, fingerprint=fp, is_new=True, discovery=df)
            )
            continue

        fid, rec = match
        if rec.status == "accepted_risk":
            # Suppressed
            continue
        if rec.status == "open":
            # Persisting; refresh description if useful
            if df.description:
                rec.data.description = df.description
            if df.remediation:
                rec.data.remediation = df.remediation
            if df.line_range:
                rec.data.line_range = df.line_range
            rec.last_seen_at = now
            rec.last_seen_commit = commit_sha
            # Only add classified if not already needs_human
            if fid not in result.needs_human_ids:
                result.classified.append(
                    ClassifiedFinding(finding_id=fid, fingerprint=rec.fingerprint, discovery=df)
                )
            continue
        if rec.status == "resolved":
            # Regression
            rec.status = "open"
            rec.last_seen_at = now
            rec.last_seen_commit = commit_sha
            rec.resolved_at = None
            rec.resolved_commit = None
            # Refresh data from discovery
            rec.data.title = df.title
            rec.data.severity = df.severity
            rec.data.confidence = df.confidence
            rec.data.description = df.description
            rec.data.remediation = df.remediation
            if df.line_range:
                rec.data.line_range = df.line_range
            result.classified.append(
                ClassifiedFinding(
                    finding_id=fid,
                    fingerprint=rec.fingerprint,
                    is_regression=True,
                    discovery=df,
                )
            )

    # Counts
    counts = RunCounts()
    new_ids = {c.finding_id for c in result.classified if c.is_new}
    regression_ids = {c.finding_id for c in result.classified if c.is_regression}
    needs_human = set(result.needs_human_ids)

    counts.new = len(new_ids)
    counts.regressions = len(regression_ids)
    counts.needs_human = len(needs_human)
    counts.resolved = len(result.resolved_this_run)
    counts.accepted_risk = sum(1 for r in state.findings.values() if r.status == "accepted_risk")
    counts.open_persisting = sum(
        1
        for fid, r in state.findings.items()
        if r.status == "open" and fid not in new_ids and fid not in regression_ids
    )
    result.counts = counts
    return result


def severity_meets_threshold(severity: str, threshold: str) -> bool:
    if threshold == "none":
        return False
    return SEVERITY_ORDER.get(severity, 0) >= SEVERITY_ORDER.get(threshold, 99)


def should_fail(
    reconcile_result: ReconcileResult,
    config: MoralConfig,
) -> tuple[bool, str]:
    """Evaluate fail_on_* after successful reconcile. Returns (should_fail, reason)."""
    if config.reporting.fail_on_incomplete and reconcile_result.incomplete_passes:
        return True, f"incomplete passes: {', '.join(reconcile_result.incomplete_passes)}"

    threshold = config.reporting.fail_on_new_severity
    if threshold != "none":
        for c in reconcile_result.classified:
            if not c.is_new:
                continue
            rec = reconcile_result.state.findings.get(c.finding_id)
            if rec and severity_meets_threshold(rec.data.severity, threshold):
                return True, f"new {rec.data.severity} finding {c.finding_id} >= {threshold}"
    return False, ""
