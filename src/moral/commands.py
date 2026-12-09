"""Command implementations for the moral CLI."""

from __future__ import annotations

import os
import sys
from pathlib import Path

from moral.batch import (
    BatchWaitAborted,
    build_batch_requests,
    collect_batch_results,
    dump_request_jsonl,
    get_batch_status,
    pending_age_hours,
    submit_batch,
    wait_for_batch,
)
from moral.config import MoralConfig, ReviewMode
from moral.gitutil import git_commit_sha, git_repo_name
from moral.pack import pack_repository, refine_token_count
from moral.reconcile import reconcile, should_fail
from moral.report import render_report, write_reports
from moral.results import ResultsShippingError, ship_results
from moral.schemas import PassResult, RunSummary, RunUsage, utc_now_iso
from moral.state import load_state, save_state, state_lock


class CommandError(RuntimeError):
    def __init__(self, message: str, exit_code: int = 1):
        super().__init__(message)
        self.exit_code = exit_code


def _privacy_ok(config: MoralConfig, i_understand: bool) -> bool:
    return bool(config.privacy.acknowledge_anthropic_upload or i_understand)


def _effective_mode(config: MoralConfig, agentic: bool) -> ReviewMode:
    return "agentic" if agentic or config.mode == "agentic" else "batch"


def cmd_pack(root: Path, config: MoralConfig) -> int:
    pack = pack_repository(root, config)
    api_key = os.environ.get("ANTHROPIC_API_KEY")
    base_url = os.environ.get("ANTHROPIC_BASE_URL")
    pack = refine_token_count(pack, api_key, config.model, base_url)

    print(f"Packed {len(pack.files)} files (skipped {len(pack.skipped)}):")
    for f in pack.files:
        flag = " [redacted]" if f.redacted else ""
        print(f"  {f.path}{flag}")
    if pack.skipped:
        print("Skipped:")
        for s in pack.skipped[:50]:
            print(f"  {s}")
        if len(pack.skipped) > 50:
            print(f"  ... and {len(pack.skipped) - 50} more")

    label = "tokens" if pack.token_source == "count_tokens" else "tokens (estimate)"
    print(f"Token count ({pack.token_source}): {pack.token_estimate} {label}")
    print(f"Budget max_input_tokens: {config.context.max_input_tokens}")

    if pack.token_estimate > config.context.max_input_tokens:
        print("ERROR: packed context exceeds max_input_tokens", file=sys.stderr)
        return 2
    return 0


def _finalize_pass_results(
    root: Path,
    config: MoralConfig,
    state,
    *,
    pass_results: list[PassResult],
    usage: RunUsage,
    commit_sha: str,
    batch_id: str | None,
) -> int:
    """Reconcile, report, ship — shared by batch collect and agentic run."""
    now = utc_now_iso()
    rr = reconcile(state, pass_results, config, commit_sha, now=now)
    report_md = render_report(
        repo_name=git_repo_name(root),
        commit_sha=commit_sha,
        completed_at=now,
        model=config.model,
        reconcile_result=rr,
        usage=usage,
        config=config,
    )
    write_reports(
        report_md,
        root / config.reporting.output_dir,
        commit_sha,
        now,
        config.state.reports_retention_days,
    )
    run = RunSummary(
        run_id=f"{now[:10]}-{commit_sha[:7]}",
        commit_sha=commit_sha,
        batch_id=batch_id,
        completed_at=now,
        counts=rr.counts,
        incomplete_passes=rr.incomplete_passes,
        usage=usage,
    )
    rr.state.runs.append(run)
    rr.state.pending_batch = None
    save_state(root / config.state.path, rr.state, config.state.runs_retention)

    try:
        ship_results(root, config)
    except ResultsShippingError as e:
        print(f"ERROR shipping results: {e}", file=sys.stderr)
        return 1

    print(f"Reconciled run {run.run_id}: {rr.counts.model_dump()}")
    print(
        "Usage: "
        f"input={usage.input_tokens} "
        f"cache_creation={usage.cache_creation_tokens} "
        f"cache_read={usage.cache_read_tokens} "
        f"output={usage.output_tokens} "
        f"est_usd={usage.estimated_cost_usd:.4f}"
        + (" (prompt cache off)" if not config.cache.enabled else "")
    )
    fail, reason = should_fail(rr, config)
    if fail:
        print(f"fail_on triggered: {reason}", file=sys.stderr)
        return 1
    return 0


def cmd_agentic(
    root: Path,
    config: MoralConfig,
    *,
    i_understand: bool = False,
    dry_run: bool = False,
    force: bool = False,
) -> int:
    """Blocking agentic review (Messages API + tools). No Batches discount."""
    if not _privacy_ok(config, i_understand):
        raise CommandError(
            "Privacy gate: set privacy.acknowledge_anthropic_upload: true in moral.yaml "
            "or pass --i-understand-code-leaves-this-machine",
            exit_code=1,
        )

    print(
        "WARNING: agentic mode uses the live Messages API (no Message Batches discount). "
        "Cost is typically higher than batch mode.",
        file=sys.stderr,
    )

    with state_lock(root / config.state.path):
        state = load_state(root / config.state.path)
        if state.pending_batch is not None and not force:
            raise CommandError(
                f"pending_batch already set ({state.pending_batch.batch_id}). "
                "Finish with moral collect, or pass --force to abandon it in state before agentic.",
                exit_code=1,
            )
        if state.pending_batch is not None and force:
            print(
                f"WARNING: abandoning in-flight batch {state.pending_batch.batch_id} in state "
                "(no API cancel in v1; Anthropic may still bill/complete it).",
                file=sys.stderr,
            )
            state.pending_batch = None
            save_state(root / config.state.path, state, config.state.runs_retention)

        from moral.pack import select_paths

        allowed = select_paths(root, config)
        print(
            f"agentic: {len(allowed)} allowlisted files under {root} "
            f"(max_turns={config.agentic.max_turns}, max_files_read={config.agentic.max_files_read})"
        )
        if dry_run:
            print("dry-run: not calling Anthropic (agentic)")
            for p in allowed[:50]:
                print(f"  {p}")
            if len(allowed) > 50:
                print(f"  ... and {len(allowed) - 50} more")
            return 0

        api_key = os.environ.get("ANTHROPIC_API_KEY")
        if not api_key:
            raise CommandError("ANTHROPIC_API_KEY is required for agentic mode", exit_code=1)

        from moral.agentic import run_agentic_review

        def on_pass(kind: str, pass_id: str) -> None:
            print(f"agentic {kind}: {pass_id}")

        def on_turn(turn: int, kind: str) -> None:
            print(f"  turn {turn}/{config.agentic.max_turns} ({kind})")

        pass_results, usage = run_agentic_review(
            root=root,
            config=config,
            state=state,
            api_key=api_key,
            base_url=os.environ.get("ANTHROPIC_BASE_URL"),
            on_pass=on_pass,
            on_turn=on_turn,
        )
        commit = git_commit_sha(root)
        # Reload state in case anything else changed; we hold the lock for the whole run.
        state = load_state(root / config.state.path)
        return _finalize_pass_results(
            root,
            config,
            state,
            pass_results=pass_results,
            usage=usage,
            commit_sha=commit,
            batch_id=None,
        )


def cmd_submit(
    root: Path,
    config: MoralConfig,
    *,
    force: bool = False,
    i_understand: bool = False,
    dry_run: bool = False,
    agentic: bool = False,
) -> int:
    if _effective_mode(config, agentic) == "agentic":
        return cmd_agentic(
            root,
            config,
            i_understand=i_understand,
            dry_run=dry_run,
            force=force,
        )

    if not _privacy_ok(config, i_understand):
        raise CommandError(
            "Privacy gate: set privacy.acknowledge_anthropic_upload: true in moral.yaml "
            "or pass --i-understand-code-leaves-this-machine",
            exit_code=1,
        )

    with state_lock(root / config.state.path):
        state = load_state(root / config.state.path)
        if state.pending_batch is not None and not force:
            raise CommandError(
                f"pending_batch already set ({state.pending_batch.batch_id}). "
                "Use --force to abandon it in state (Anthropic may still bill/complete it).",
                exit_code=1,
            )
        if state.pending_batch is not None and force:
            print(
                f"WARNING: abandoning in-flight batch {state.pending_batch.batch_id} in state "
                "(no API cancel in v1; Anthropic may still bill/complete it).",
                file=sys.stderr,
            )

        pack = pack_repository(root, config)
        api_key = os.environ.get("ANTHROPIC_API_KEY")
        base_url = os.environ.get("ANTHROPIC_BASE_URL")
        pack = refine_token_count(pack, api_key, config.model, base_url)
        if pack.token_estimate > config.context.max_input_tokens:
            raise CommandError(
                "packed context exceeds max_input_tokens "
                "(try moral run --agentic for large repos)",
                exit_code=2,
            )

        requests = build_batch_requests(packed_text=pack.packed_text, config=config, state=state)
        commit = git_commit_sha(root)
        dump_path = root / ".moral" / "last_batch_requests.jsonl"
        dump_request_jsonl(requests, dump_path)
        print(f"Prepared {len(requests)} batch requests → {dump_path}")

        if dry_run:
            print("dry-run: not submitting to Anthropic")
            return 0

        if not api_key:
            raise CommandError("ANTHROPIC_API_KEY is required for submit", exit_code=1)

        batch_id = submit_batch(requests, api_key=api_key, base_url=base_url)
        from moral.schemas import PendingBatch

        state.pending_batch = PendingBatch(
            batch_id=batch_id,
            commit_sha=commit,
            submitted_at=utc_now_iso(),
            verify_request_count=sum(1 for r in requests if r.kind == "verify"),
            discovery_pass_ids=[r.pass_id for r in requests if r.kind == "discovery"],
        )
        # Persist request specs metadata for collect parsing (custom_id mapping is enough)
        meta = root / ".moral" / "pending_requests.json"
        meta.parent.mkdir(parents=True, exist_ok=True)
        import json

        meta.write_text(
            json.dumps(
                [{"custom_id": r.custom_id, "pass_id": r.pass_id, "kind": r.kind} for r in requests],
                indent=2,
            ),
            encoding="utf-8",
        )
        save_state(root / config.state.path, state, config.state.runs_retention)
        print(f"Submitted batch {batch_id} for commit {commit}")
        return 0


def _batch_status(batch) -> str:
    return getattr(batch, "processing_status", None) or (
        batch.get("processing_status") if isinstance(batch, dict) else "unknown"
    )


def _clear_expired_pending(root: Path, config: MoralConfig, state, pending) -> int:
    age = pending_age_hours(pending)
    print(
        f"ERROR: pending batch {pending.batch_id} older than "
        f"{config.collect.max_pending_age_hours}h ({age:.1f}h) — marking failed",
        file=sys.stderr,
    )
    state.pending_batch = None
    save_state(root / config.state.path, state, config.state.runs_retention)
    return 1


def _reconcile_ended(
    root: Path,
    config: MoralConfig,
    state,
    *,
    client,
) -> int:
    pending = state.pending_batch
    assert pending is not None

    raw_dir = root / ".moral" / "raw"
    pass_results, usage = collect_batch_results(
        pending.batch_id,
        request_specs=None,
        config=config,
        client=client,
        raw_dir=raw_dir,
    )
    return _finalize_pass_results(
        root,
        config,
        state,
        pass_results=pass_results,
        usage=usage,
        commit_sha=pending.commit_sha,
        batch_id=pending.batch_id,
    )


def _format_elapsed(seconds: float) -> str:
    total = int(max(0, seconds))
    hours, rem = divmod(total, 3600)
    minutes, secs = divmod(rem, 60)
    if hours:
        return f"{hours}h{minutes:02d}m{secs:02d}s"
    if minutes:
        return f"{minutes}m{secs:02d}s"
    return f"{secs}s"


def _wait_for_pending_batch(
    pending,
    config: MoralConfig,
    *,
    timeout: int,
    client,
) -> None:
    poll = config.collect.poll_interval_seconds
    max_age = config.collect.max_pending_age_hours
    print(
        f"Waiting for batch {pending.batch_id}: poll every {poll}s, "
        f"timeout {timeout}s, max age {max_age}h"
    )

    def on_poll(_batch, info: dict) -> None:
        status = info.get("status") or "unknown"
        elapsed = _format_elapsed(float(info.get("elapsed_seconds") or 0))
        print(
            f"batch {pending.batch_id}: status={status} "
            f"elapsed={elapsed} next_poll={poll}s"
        )

    def should_abort() -> str | None:
        age = pending_age_hours(pending)
        if age > max_age:
            return (
                f"pending batch {pending.batch_id} older than "
                f"{max_age}h ({age:.1f}h) — marking failed"
            )
        return None

    try:
        wait_for_batch(
            pending.batch_id,
            poll_interval=poll,
            timeout=timeout,
            client=client,
            on_poll=on_poll,
            should_abort=should_abort,
        )
    except TimeoutError as e:
        raise CommandError(str(e), exit_code=1) from e
    except BatchWaitAborted as e:
        raise CommandError(str(e), exit_code=1) from e


def cmd_collect(
    root: Path,
    config: MoralConfig,
    *,
    wait: bool = False,
    timeout: int | None = None,
) -> int:
    timeout = timeout if timeout is not None else config.collect.timeout_seconds
    state_file = root / config.state.path

    with state_lock(state_file):
        state = load_state(state_file)
        if state.pending_batch is None:
            print("No pending_batch — nothing to collect")
            return 0
        pending = state.pending_batch
        if pending_age_hours(pending) > config.collect.max_pending_age_hours:
            return _clear_expired_pending(root, config, state, pending)
        if not wait:
            api_key = os.environ.get("ANTHROPIC_API_KEY")
            if not api_key:
                raise CommandError("ANTHROPIC_API_KEY is required for collect", exit_code=1)
            from moral.batch import get_client

            client = get_client(api_key)
            batch = get_batch_status(pending.batch_id, client=client)
            status = _batch_status(batch)
            if status != "ended":
                print(f"still pending: batch {pending.batch_id} status={status}")
                return 0
            return _reconcile_ended(root, config, state, client=client)

    # Blocking wait: release the state lock while polling so cron/collect can observe state.
    api_key = os.environ.get("ANTHROPIC_API_KEY")
    if not api_key:
        raise CommandError("ANTHROPIC_API_KEY is required for collect", exit_code=1)
    from moral.batch import get_client

    client = get_client(api_key)
    try:
        _wait_for_pending_batch(pending, config, timeout=timeout, client=client)
    except CommandError as e:
        if "older than" in str(e):
            with state_lock(state_file):
                state = load_state(state_file)
                if (
                    state.pending_batch is not None
                    and state.pending_batch.batch_id == pending.batch_id
                ):
                    return _clear_expired_pending(root, config, state, state.pending_batch)
        raise

    print(f"batch {pending.batch_id}: ended — reconciling")
    with state_lock(state_file):
        state = load_state(state_file)
        if state.pending_batch is None:
            print("No pending_batch after wait — nothing to reconcile")
            return 0
        if state.pending_batch.batch_id != pending.batch_id:
            print(
                f"pending_batch changed during wait "
                f"({pending.batch_id} → {state.pending_batch.batch_id}); not reconciling"
            )
            return 0
        if pending_age_hours(state.pending_batch) > config.collect.max_pending_age_hours:
            return _clear_expired_pending(root, config, state, state.pending_batch)
        return _reconcile_ended(root, config, state, client=client)


def cmd_run(
    root: Path,
    config: MoralConfig,
    *,
    timeout: int | None = None,
    force: bool = False,
    i_understand: bool = False,
    agentic: bool = False,
) -> int:
    """Submit a batch and wait, or run a blocking agentic review when mode is agentic."""
    if _effective_mode(config, agentic) == "agentic":
        print("moral run: agentic Messages API tool loop (blocking; no Batches)")
        return cmd_agentic(root, config, i_understand=i_understand, force=force)

    timeout = timeout if timeout is not None else config.collect.timeout_seconds
    print(
        "moral run: submit + wait for results "
        f"(poll {config.collect.poll_interval_seconds}s, timeout {timeout}s)"
    )
    rc = cmd_submit(root, config, force=force, i_understand=i_understand, agentic=False)
    if rc != 0:
        return rc
    return cmd_collect(root, config, wait=True, timeout=timeout)


def cmd_list(root: Path, config: MoralConfig, status: str = "open") -> int:
    state = load_state(root / config.state.path)
    for fid, rec in sorted(state.findings.items()):
        if status != "all" and rec.status != status:
            continue
        d = rec.data
        print(
            f"{fid}\t{rec.status}\t{d.severity}\t{d.title}\t{d.file_path}:{d.line_range or '?'}"
        )
    return 0


def cmd_show(root: Path, config: MoralConfig, finding_id: str) -> int:
    state = load_state(root / config.state.path)
    rec = state.findings.get(finding_id)
    if not rec:
        raise CommandError(f"Unknown finding id: {finding_id}")
    import json

    print(json.dumps(rec.model_dump(mode="json"), indent=2))
    return 0


def cmd_accept(root: Path, config: MoralConfig, finding_id: str, reason: str) -> int:
    with state_lock(root / config.state.path):
        state = load_state(root / config.state.path)
        rec = state.findings.get(finding_id)
        if not rec:
            raise CommandError(f"Unknown finding id: {finding_id}")
        if not reason.strip():
            raise CommandError("--reason is required")
        rec.status = "accepted_risk"
        rec.accepted_risk_reason = reason.strip()
        save_state(root / config.state.path, state, config.state.runs_retention)
        print(f"{finding_id} → accepted_risk")
        return 0


def cmd_unaccept(root: Path, config: MoralConfig, finding_id: str) -> int:
    with state_lock(root / config.state.path):
        state = load_state(root / config.state.path)
        rec = state.findings.get(finding_id)
        if not rec:
            raise CommandError(f"Unknown finding id: {finding_id}")
        if rec.status != "accepted_risk":
            raise CommandError(f"{finding_id} is not accepted_risk (status={rec.status})")
        rec.status = "open"
        rec.accepted_risk_reason = None
        save_state(root / config.state.path, state, config.state.runs_retention)
        print(f"{finding_id} → open (unaccepted)")
        return 0


def cmd_reopen(root: Path, config: MoralConfig, finding_id: str) -> int:
    with state_lock(root / config.state.path):
        state = load_state(root / config.state.path)
        rec = state.findings.get(finding_id)
        if not rec:
            raise CommandError(f"Unknown finding id: {finding_id}")
        if rec.status != "resolved":
            raise CommandError(f"{finding_id} is not resolved (status={rec.status})")
        rec.status = "open"
        rec.resolved_at = None
        rec.resolved_commit = None
        save_state(root / config.state.path, state, config.state.runs_retention)
        print(f"{finding_id} → open (reopened)")
        return 0
