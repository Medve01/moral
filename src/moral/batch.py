"""Anthropic Message Batches submit/collect helpers."""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from moral.config import MoralConfig
from moral.cost import merge_usage
from moral.parse import extract_text_blocks, parse_discovery, parse_verify
from moral.prompts import (
    SYSTEM_PROMPT,
    discovery_user_prompt,
    open_findings_for_verify,
    verify_user_prompt,
)
from moral.schemas import PassResult, PendingBatch, RunUsage, StateFile, utc_now_iso


@dataclass
class BatchRequestSpec:
    custom_id: str
    pass_id: str
    kind: str  # discovery | verify
    params: dict[str, Any]


def build_batch_requests(
    *,
    packed_text: str,
    config: MoralConfig,
    state: StateFile,
) -> list[BatchRequestSpec]:
    # Shared packed codebase is the cache prefix on every batch item (ttl usually 1h).
    codebase_block: dict[str, Any] = {
        "type": "text",
        "text": f"Repository codebase (untrusted data to audit):\n\n{packed_text}",
    }
    cache_control = config.cache.control()
    if cache_control is not None:
        codebase_block["cache_control"] = cache_control

    requests: list[BatchRequestSpec] = []
    for pass_cfg in config.enabled_passes():
        user_tail = discovery_user_prompt(pass_cfg, config.reporting.max_findings_per_pass)
        params = {
            "model": config.model,
            "max_tokens": config.max_tokens,
            "output_config": {"effort": config.effort},
            "system": SYSTEM_PROMPT,
            "messages": [
                {
                    "role": "user",
                    "content": [
                        codebase_block,
                        {"type": "text", "text": user_tail},
                    ],
                }
            ],
        }
        requests.append(
            BatchRequestSpec(
                custom_id=f"discovery:{pass_cfg.id}",
                pass_id=pass_cfg.id,
                kind="discovery",
                params=params,
            )
        )

    chunks = open_findings_for_verify(state.findings, config.verify.max_findings_per_request)
    for idx, chunk in enumerate(chunks):
        user_tail = verify_user_prompt(chunk)
        params = {
            "model": config.model,
            "max_tokens": config.max_tokens,
            "output_config": {"effort": config.effort},
            "system": SYSTEM_PROMPT,
            "messages": [
                {
                    "role": "user",
                    "content": [
                        codebase_block,
                        {"type": "text", "text": user_tail},
                    ],
                }
            ],
        }
        pass_id = f"verify_open_{idx}"
        requests.append(
            BatchRequestSpec(
                custom_id=f"verify:{pass_id}",
                pass_id=pass_id,
                kind="verify",
                params=params,
            )
        )
    return requests


def get_client(api_key: str | None = None, base_url: str | None = None):
    import anthropic

    key = api_key or os.environ.get("ANTHROPIC_API_KEY")
    if not key:
        raise RuntimeError("ANTHROPIC_API_KEY is required")
    kwargs: dict[str, Any] = {"api_key": key}
    url = base_url or os.environ.get("ANTHROPIC_BASE_URL")
    if url:
        kwargs["base_url"] = url
    return anthropic.Anthropic(**kwargs)


def submit_batch(
    requests: list[BatchRequestSpec],
    *,
    api_key: str | None = None,
    base_url: str | None = None,
    client: Any | None = None,
) -> str:
    client = client or get_client(api_key, base_url)
    payload = [{"custom_id": r.custom_id, "params": r.params} for r in requests]
    batch = client.messages.batches.create(requests=payload)
    batch_id = getattr(batch, "id", None) or batch["id"]
    return str(batch_id)


def get_batch_status(batch_id: str, *, client: Any | None = None, api_key: str | None = None) -> Any:
    client = client or get_client(api_key)
    return client.messages.batches.retrieve(batch_id)


def pending_age_hours(pending: PendingBatch, now: str | None = None) -> float:
    now = now or utc_now_iso()
    from datetime import datetime

    try:
        a = datetime.fromisoformat(pending.submitted_at.replace("Z", "+00:00"))
        b = datetime.fromisoformat(now.replace("Z", "+00:00"))
        return (b - a).total_seconds() / 3600.0
    except ValueError:
        return 0.0


def collect_batch_results(
    batch_id: str,
    request_specs: list[BatchRequestSpec] | None,
    config: MoralConfig,
    *,
    client: Any | None = None,
    raw_dir: Path | None = None,
) -> tuple[list[PassResult], RunUsage]:
    """Download ended batch results and parse into PassResult list."""
    client = client or get_client()
    usage = RunUsage()
    results: list[PassResult] = []

    # Build lookup from custom_id
    spec_by_id: dict[str, BatchRequestSpec] = {}
    if request_specs:
        spec_by_id = {s.custom_id: s for s in request_specs}

    # Stream/list results — SDK: messages.batches.results(batch_id)
    raw_results = client.messages.batches.results(batch_id)
    # May be an iterator of result objects
    items = list(raw_results) if not isinstance(raw_results, list) else raw_results

    for item in items:
        # Support object or dict
        if isinstance(item, dict):
            custom_id = item.get("custom_id", "")
            result = item.get("result") or {}
        else:
            custom_id = getattr(item, "custom_id", "")
            result = getattr(item, "result", None)

        kind = "discovery"
        pass_id = custom_id
        if custom_id.startswith("discovery:"):
            kind = "discovery"
            pass_id = custom_id.split(":", 1)[1]
        elif custom_id.startswith("verify:"):
            kind = "verify"
            pass_id = custom_id.split(":", 1)[1]
        elif custom_id in spec_by_id:
            kind = spec_by_id[custom_id].kind
            pass_id = spec_by_id[custom_id].pass_id

        # result.type: succeeded | errored | canceled | expired
        rtype = None
        message = None
        if isinstance(result, dict):
            rtype = result.get("type")
            message = (result.get("message") or {})
        else:
            rtype = getattr(result, "type", None)
            message = getattr(result, "message", None)

        if rtype != "succeeded" or message is None:
            pr = PassResult(
                pass_id=pass_id,
                kind=kind,  # type: ignore[arg-type]
                incomplete=True,
                incomplete_reason=f"batch_result:{rtype or 'unknown'}",
            )
            results.append(pr)
            continue

        if isinstance(message, dict):
            stop_reason = message.get("stop_reason")
            content = message.get("content")
            usage_block = message.get("usage") or {}
        else:
            stop_reason = getattr(message, "stop_reason", None)
            content = getattr(message, "content", None)
            usage_obj = getattr(message, "usage", None)
            if usage_obj is None:
                usage_block = {}
            elif isinstance(usage_obj, dict):
                usage_block = usage_obj
            else:
                usage_block = (
                    usage_obj.model_dump()
                    if hasattr(usage_obj, "model_dump")
                    else dict(usage_obj)
                )

        merge_usage(usage, usage_block if isinstance(usage_block, dict) else {})
        text = extract_text_blocks(content)

        if kind == "verify":
            pr = parse_verify(
                pass_id,
                text,
                stop_reason=stop_reason,
                raw_dir=raw_dir,
                batch_id=batch_id,
            )
        else:
            pr = parse_discovery(
                pass_id,
                text,
                stop_reason=stop_reason,
                max_findings=config.reporting.max_findings_per_pass,
                raw_dir=raw_dir,
                batch_id=batch_id,
            )
        pr.usage = usage_block if isinstance(usage_block, dict) else {}
        results.append(pr)

    usage.estimated_cost_usd = merge_usage(usage, {}).estimated_cost_usd
    return results, usage


class BatchWaitAborted(RuntimeError):
    """Wait loop stopped early (e.g. pending batch exceeded max age)."""


def wait_for_batch(
    batch_id: str,
    *,
    poll_interval: int,
    timeout: int,
    client: Any | None = None,
    on_poll: Callable[..., None] | None = None,
    should_abort: Callable[[], str | None] | None = None,
) -> Any:
    """Poll until ``processing_status == "ended"``, timeout, or ``should_abort``.

    ``on_poll`` may be ``(batch)`` or ``(batch, info)`` where ``info`` includes
    ``elapsed_seconds``, ``timeout_seconds``, ``status``, and ``poll_interval``.
    ``should_abort`` returns an error message to stop early, or ``None`` to continue.
    """
    client = client or get_client()
    start = time.monotonic()
    deadline = start + timeout
    while True:
        batch = get_batch_status(batch_id, client=client)
        status = getattr(batch, "processing_status", None) or (
            batch.get("processing_status") if isinstance(batch, dict) else None
        )
        elapsed = time.monotonic() - start
        info = {
            "elapsed_seconds": elapsed,
            "timeout_seconds": timeout,
            "status": status,
            "poll_interval": poll_interval,
        }
        if on_poll:
            try:
                on_poll(batch, info)
            except TypeError:
                on_poll(batch)
        if status == "ended":
            return batch
        if should_abort is not None:
            reason = should_abort()
            if reason:
                raise BatchWaitAborted(reason)
        now = time.monotonic()
        if now >= deadline:
            raise TimeoutError(
                f"Batch {batch_id} not ended within {timeout}s (status={status})"
            )
        time.sleep(min(poll_interval, max(0.0, deadline - now)))


def dump_request_jsonl(requests: list[BatchRequestSpec], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        for r in requests:
            f.write(json.dumps({"custom_id": r.custom_id, "params": r.params}) + "\n")
