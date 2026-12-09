"""Opt-in agentic review: Anthropic Messages API + repo exploration tools.

Used when ``mode: agentic`` or ``--agentic``. Does **not** pack the whole repo into
one prompt (avoids ``max_input_tokens`` one-shot failures). No Message Batches
discount — live Messages pricing applies.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from moral.config import MoralConfig, PassConfig
from moral.cost import merge_usage
from moral.pack import (
    MAX_FILE_BYTES,
    _is_probably_binary,
    redact_content,
    select_paths,
)
from moral.parse import parse_discovery, parse_verify
from moral.prompts import (
    SYSTEM_PROMPT,
    agentic_discovery_user_prompt,
    agentic_verify_user_prompt,
    open_findings_for_verify,
)
from moral.schemas import PassResult, RunUsage, StateFile

# Anthropic tool definitions for the Messages API
LIST_FILES_TOOL: dict[str, Any] = {
    "name": "list_files",
    "description": (
        "List repository relative paths available for audit under the configured "
        "include/exclude and safety policy. Optional prefix filters by path prefix."
    ),
    "input_schema": {
        "type": "object",
        "properties": {
            "prefix": {
                "type": "string",
                "description": "Optional path prefix (e.g. 'src/' or 'api').",
            },
        },
        "required": [],
    },
}

READ_FILE_TOOL: dict[str, Any] = {
    "name": "read_file",
    "description": (
        "Read one allowed text file by relative path. Content may be redacted for "
        "secrets. Refuses paths outside the allowlist, binaries, or oversized files."
    ),
    "input_schema": {
        "type": "object",
        "properties": {
            "path": {
                "type": "string",
                "description": "Repository-relative POSIX path to read.",
            },
        },
        "required": ["path"],
    },
}

SUBMIT_FINDINGS_TOOL: dict[str, Any] = {
    "name": "submit_findings",
    "description": (
        "Submit the final discovery JSON envelope for this pass. Call once when "
        "exploration is complete. findings may be an empty list."
    ),
    "input_schema": {
        "type": "object",
        "properties": {
            "findings": {
                "type": "array",
                "description": "Discovery findings matching the required schema.",
                "items": {"type": "object"},
            },
        },
        "required": ["findings"],
    },
}

SUBMIT_VERDICTS_TOOL: dict[str, Any] = {
    "name": "submit_verdicts",
    "description": (
        "Submit the final verify JSON envelope. Call once when done. Emit exactly "
        "one verdict per open finding id provided."
    ),
    "input_schema": {
        "type": "object",
        "properties": {
            "verdicts": {
                "type": "array",
                "description": "Verify verdicts matching the required schema.",
                "items": {"type": "object"},
            },
        },
        "required": ["verdicts"],
    },
}


@dataclass
class ToolOutcome:
    """Result of executing one tool call."""

    content: str
    is_error: bool = False
    submitted_payload: dict[str, Any] | None = None


@dataclass
class RepoExplorer:
    """Filesystem tools bounded by pack include/exclude and safety policy."""

    root: Path
    config: MoralConfig
    allowed: set[str] = field(default_factory=set)
    files_read: int = 0

    def __post_init__(self) -> None:
        self.root = Path(self.root).resolve()
        if not self.allowed:
            self.allowed = set(select_paths(self.root, self.config))

    def _normalize_rel(self, path: str) -> str | None:
        raw = (path or "").strip().replace("\\", "/")
        if not raw or raw.startswith("/") or ".." in Path(raw).parts:
            return None
        candidate = (self.root / raw).resolve()
        try:
            candidate.relative_to(self.root)
        except ValueError:
            return None
        rel = candidate.relative_to(self.root).as_posix()
        if rel not in self.allowed:
            return None
        return rel

    def list_files(self, prefix: str = "") -> ToolOutcome:
        prefix = (prefix or "").strip().replace("\\", "/")
        if prefix and (prefix.startswith("/") or ".." in Path(prefix).parts):
            return ToolOutcome(content="error: invalid prefix", is_error=True)
        matches = sorted(p for p in self.allowed if not prefix or p.startswith(prefix))
        # Cap listing size in the tool response to keep context manageable
        cap = 500
        truncated = len(matches) > cap
        body = {
            "count": len(matches),
            "truncated": truncated,
            "paths": matches[:cap],
        }
        return ToolOutcome(content=json.dumps(body))

    def read_file(self, path: str) -> ToolOutcome:
        if self.files_read >= self.config.agentic.max_files_read:
            return ToolOutcome(
                content=(
                    f"error: max_files_read ({self.config.agentic.max_files_read}) "
                    "reached for this pass"
                ),
                is_error=True,
            )
        rel = self._normalize_rel(path)
        if rel is None:
            return ToolOutcome(
                content="error: path not allowed (outside root, excluded, or missing from allowlist)",
                is_error=True,
            )
        full = self.root / rel
        if not full.is_file():
            return ToolOutcome(content=f"error: not a file: {rel}", is_error=True)
        try:
            size = full.stat().st_size
        except OSError as e:
            return ToolOutcome(content=f"error: stat failed: {e}", is_error=True)
        if size > MAX_FILE_BYTES:
            return ToolOutcome(
                content=f"error: file exceeds {MAX_FILE_BYTES} bytes",
                is_error=True,
            )
        try:
            raw = full.read_bytes()
        except OSError as e:
            return ToolOutcome(content=f"error: read failed: {e}", is_error=True)
        if _is_probably_binary(raw):
            return ToolOutcome(content=f"error: binary file skipped: {rel}", is_error=True)
        text = raw.decode("utf-8")
        text, redacted = redact_content(text)
        self.files_read += 1
        header = f"===== FILE: {rel} ====="
        if redacted:
            header += " [redacted]"
        return ToolOutcome(content=f"{header}\n{text}")

    def dispatch(self, name: str, tool_input: dict[str, Any], *, kind: str) -> ToolOutcome:
        if name == "list_files":
            return self.list_files(str(tool_input.get("prefix") or ""))
        if name == "read_file":
            return self.read_file(str(tool_input.get("path") or ""))
        if name == "submit_findings" and kind == "discovery":
            findings = tool_input.get("findings")
            if not isinstance(findings, list):
                return ToolOutcome(content="error: findings must be an array", is_error=True)
            return ToolOutcome(
                content="findings accepted",
                submitted_payload={"findings": findings},
            )
        if name == "submit_verdicts" and kind == "verify":
            verdicts = tool_input.get("verdicts")
            if not isinstance(verdicts, list):
                return ToolOutcome(content="error: verdicts must be an array", is_error=True)
            return ToolOutcome(
                content="verdicts accepted",
                submitted_payload={"verdicts": verdicts},
            )
        return ToolOutcome(content=f"error: unknown tool {name!r}", is_error=True)


def _usage_dict(message: Any) -> dict[str, Any]:
    usage_obj = getattr(message, "usage", None)
    if usage_obj is None:
        return {}
    if isinstance(usage_obj, dict):
        return usage_obj
    if hasattr(usage_obj, "model_dump"):
        return usage_obj.model_dump()
    return {
        "input_tokens": getattr(usage_obj, "input_tokens", 0) or 0,
        "output_tokens": getattr(usage_obj, "output_tokens", 0) or 0,
        "cache_creation_input_tokens": getattr(usage_obj, "cache_creation_input_tokens", 0) or 0,
        "cache_read_input_tokens": getattr(usage_obj, "cache_read_input_tokens", 0) or 0,
    }


def _content_as_list(content: Any) -> list[Any]:
    if content is None:
        return []
    if isinstance(content, list):
        return content
    return [content]


def _tool_use_blocks(content: Any) -> list[Any]:
    blocks = []
    for block in _content_as_list(content):
        btype = block.get("type") if isinstance(block, dict) else getattr(block, "type", None)
        if btype == "tool_use":
            blocks.append(block)
    return blocks


def _block_field(block: Any, name: str, default: Any = None) -> Any:
    if isinstance(block, dict):
        return block.get(name, default)
    return getattr(block, name, default)


def create_message(client: Any, **kwargs: Any) -> Any:
    """Create a Messages API response compatible with long-running requests.

    The Anthropic SDK refuses non-streaming ``messages.create`` when
    ``max_tokens`` implies >~10 minutes of work (moral defaults to 32000).
    Prefer ``messages.stream`` + ``get_final_message()`` so callers still get
    a full Message with ``content`` / ``tool_use`` / ``usage``. Fall back to
    ``messages.create`` for test doubles that only stub create.
    """
    messages_api = client.messages
    stream_fn = getattr(messages_api, "stream", None)
    if callable(stream_fn):
        with stream_fn(**kwargs) as stream:
            return stream.get_final_message()
    return messages_api.create(**kwargs)


# Cap allowlist lines embedded in the cached system prefix (full list via list_files).
_CACHED_ALLOWLIST_CAP = 2000


def tools_with_cache(
    tools: list[dict[str, Any]],
    config: MoralConfig,
) -> list[dict[str, Any]]:
    """Copy tools and mark the last definition with ``cache_control`` when enabled."""
    out = [dict(t) for t in tools]
    cache_control = config.cache.control()
    if cache_control is not None and out:
        out[-1] = {**out[-1], "cache_control": cache_control}
    return out


def system_with_cache(
    config: MoralConfig,
    allowlist: set[str] | list[str],
) -> str | list[dict[str, Any]]:
    """Build system prompt; when caching is on, return blocks with allowlist + breakpoint.

    Prefix order for Anthropic caches is tools → system → messages. Embedding the
    allowlist in system keeps the stable agentic prefix identical across tool-loop turns.
    """
    cache_control = config.cache.control()
    if cache_control is None:
        return SYSTEM_PROMPT

    paths = sorted(allowlist)
    truncated = len(paths) > _CACHED_ALLOWLIST_CAP
    shown = paths[:_CACHED_ALLOWLIST_CAP]
    allow_lines = "\n".join(shown)
    note = (
        f"\n… truncated ({len(paths)} total; use list_files for the rest)"
        if truncated
        else ""
    )
    allow_text = (
        "Allowlisted repository paths (untrusted data to audit via tools; "
        f"{len(paths)} available):\n{allow_lines}{note}"
    )
    return [
        {"type": "text", "text": SYSTEM_PROMPT},
        {"type": "text", "text": allow_text, "cache_control": cache_control},
    ]


def build_agentic_request_kwargs(
    *,
    config: MoralConfig,
    tools: list[dict[str, Any]],
    messages: list[dict[str, Any]],
    allowlist: set[str] | list[str],
) -> dict[str, Any]:
    """Assemble Messages API kwargs with optional prompt-cache breakpoints.

    When ``cache.enabled``:
    - last tool gets ``cache_control`` (tools prefix)
    - system blocks include allowlist with ``cache_control`` (tools+system prefix)
    - top-level ``cache_control`` enables automatic caching as the tool loop grows
    """
    kwargs: dict[str, Any] = {
        "model": config.model,
        "max_tokens": config.max_tokens,
        "output_config": {"effort": config.effort},
        "system": system_with_cache(config, allowlist),
        "tools": tools_with_cache(tools, config),
        "messages": messages,
    }
    cache_control = config.cache.control()
    if cache_control is not None:
        kwargs["cache_control"] = cache_control
    return kwargs


def run_tool_loop(
    *,
    client: Any,
    config: MoralConfig,
    explorer: RepoExplorer,
    kind: str,
    user_prompt: str,
    tools: list[dict[str, Any]],
    on_turn: Callable[[int, str], None] | None = None,
) -> tuple[dict[str, Any] | None, str | None, str | None, RunUsage]:
    """Run Messages API tool loop until submit_* tool or turn limit.

    Returns (submitted_payload | None, stop_reason, raw_text, usage).
    """
    usage = RunUsage()
    messages: list[dict[str, Any]] = [{"role": "user", "content": user_prompt}]
    submitted: dict[str, Any] | None = None
    last_text = ""
    stop_reason: str | None = None
    max_turns = config.agentic.max_turns

    for turn in range(1, max_turns + 1):
        if on_turn:
            on_turn(turn, kind)
        response = create_message(
            client,
            **build_agentic_request_kwargs(
                config=config,
                tools=tools,
                messages=messages,
                allowlist=explorer.allowed,
            ),
        )
        merge_usage(usage, _usage_dict(response), pricing="agentic")
        stop_reason = getattr(response, "stop_reason", None)
        content = getattr(response, "content", None)
        # Accumulate assistant message for multi-turn
        messages.append({"role": "assistant", "content": content})

        tool_blocks = _tool_use_blocks(content)
        if not tool_blocks:
            # Model ended without tools — try to treat text as JSON envelope
            from moral.parse import extract_text_blocks

            last_text = extract_text_blocks(content)
            break

        tool_results: list[dict[str, Any]] = []
        for block in tool_blocks:
            name = str(_block_field(block, "name", ""))
            tool_id = str(_block_field(block, "id", ""))
            tool_input = _block_field(block, "input", {}) or {}
            if not isinstance(tool_input, dict):
                tool_input = {}
            outcome = explorer.dispatch(name, tool_input, kind=kind)
            if outcome.submitted_payload is not None:
                submitted = outcome.submitted_payload
            tool_results.append(
                {
                    "type": "tool_result",
                    "tool_use_id": tool_id,
                    "content": outcome.content,
                    "is_error": outcome.is_error,
                }
            )
        messages.append({"role": "user", "content": tool_results})
        if submitted is not None:
            break
    else:
        stop_reason = stop_reason or "max_turns"

    return submitted, stop_reason, last_text, usage


def _discovery_tools() -> list[dict[str, Any]]:
    return [LIST_FILES_TOOL, READ_FILE_TOOL, SUBMIT_FINDINGS_TOOL]


def _verify_tools() -> list[dict[str, Any]]:
    return [LIST_FILES_TOOL, READ_FILE_TOOL, SUBMIT_VERDICTS_TOOL]


def run_discovery_pass(
    *,
    client: Any,
    root: Path,
    config: MoralConfig,
    pass_cfg: PassConfig,
    raw_dir: Path | None = None,
    run_id: str = "agentic",
    on_turn: Callable[[int, str], None] | None = None,
) -> tuple[PassResult, RunUsage]:
    explorer = RepoExplorer(root=root, config=config)
    prompt = agentic_discovery_user_prompt(
        pass_cfg,
        config.reporting.max_findings_per_pass,
        allowed_file_count=len(explorer.allowed),
    )
    submitted, stop_reason, last_text, usage = run_tool_loop(
        client=client,
        config=config,
        explorer=explorer,
        kind="discovery",
        user_prompt=prompt,
        tools=_discovery_tools(),
        on_turn=on_turn,
    )
    if submitted is not None:
        text = json.dumps(submitted)
        sr = "end_turn"
    else:
        text = last_text or ""
        sr = stop_reason
        if sr not in ("refusal", "max_tokens") and not text.strip():
            sr = "max_turns" if stop_reason in (None, "max_turns", "tool_use") else stop_reason
    # Map max_turns to incomplete via parse path: treat empty/max as incomplete
    if submitted is None and not (last_text or "").strip():
        pr = PassResult(
            pass_id=pass_cfg.id,
            kind="discovery",
            incomplete=True,
            incomplete_reason=stop_reason or "max_turns",
            raw_text=text,
        )
        return pr, usage
    pr = parse_discovery(
        pass_cfg.id,
        text,
        stop_reason=sr if sr in ("refusal", "max_tokens") else None,
        max_findings=config.reporting.max_findings_per_pass,
        raw_dir=raw_dir,
        batch_id=run_id,
    )
    if submitted is None and stop_reason == "max_turns" and not pr.findings:
        pr.incomplete = True
        pr.incomplete_reason = pr.incomplete_reason or "max_turns"
    return pr, usage


def run_verify_pass(
    *,
    client: Any,
    root: Path,
    config: MoralConfig,
    pass_id: str,
    findings_chunk: list[dict[str, Any]],
    raw_dir: Path | None = None,
    run_id: str = "agentic",
    on_turn: Callable[[int, str], None] | None = None,
) -> tuple[PassResult, RunUsage]:
    explorer = RepoExplorer(root=root, config=config)
    prompt = agentic_verify_user_prompt(findings_chunk, allowed_file_count=len(explorer.allowed))
    submitted, stop_reason, last_text, usage = run_tool_loop(
        client=client,
        config=config,
        explorer=explorer,
        kind="verify",
        user_prompt=prompt,
        tools=_verify_tools(),
        on_turn=on_turn,
    )
    if submitted is not None:
        text = json.dumps(submitted)
        sr = "end_turn"
    else:
        text = last_text or ""
        sr = stop_reason
    if submitted is None and not (last_text or "").strip():
        pr = PassResult(
            pass_id=pass_id,
            kind="verify",
            incomplete=True,
            incomplete_reason=stop_reason or "max_turns",
            raw_text=text,
        )
        return pr, usage
    pr = parse_verify(
        pass_id,
        text,
        stop_reason=sr if sr in ("refusal", "max_tokens") else None,
        raw_dir=raw_dir,
        batch_id=run_id,
    )
    if submitted is None and stop_reason == "max_turns" and not pr.verdicts:
        pr.incomplete = True
        pr.incomplete_reason = pr.incomplete_reason or "max_turns"
    return pr, usage


def run_agentic_review(
    *,
    root: Path,
    config: MoralConfig,
    state: StateFile,
    client: Any | None = None,
    api_key: str | None = None,
    base_url: str | None = None,
    on_turn: Callable[[int, str], None] | None = None,
    on_pass: Callable[[str, str], None] | None = None,
) -> tuple[list[PassResult], RunUsage]:
    """Run all discovery + verify passes via the agentic tool loop."""
    from moral.batch import get_client

    client = client or get_client(api_key or os.environ.get("ANTHROPIC_API_KEY"), base_url)
    root = Path(root).resolve()
    run_id = f"agentic-{utc_stamp()}"
    raw_dir = root / ".moral" / "raw"
    results: list[PassResult] = []
    total = RunUsage()

    for pass_cfg in config.enabled_passes():
        if on_pass:
            on_pass("discovery", pass_cfg.id)
        pr, usage = run_discovery_pass(
            client=client,
            root=root,
            config=config,
            pass_cfg=pass_cfg,
            raw_dir=raw_dir,
            run_id=run_id,
            on_turn=on_turn,
        )
        merge_usage(total, usage.model_dump(), pricing="agentic")
        results.append(pr)

    chunks = open_findings_for_verify(state.findings, config.verify.max_findings_per_request)
    for idx, chunk in enumerate(chunks):
        pass_id = f"verify_open_{idx}"
        if on_pass:
            on_pass("verify", pass_id)
        pr, usage = run_verify_pass(
            client=client,
            root=root,
            config=config,
            pass_id=pass_id,
            findings_chunk=chunk,
            raw_dir=raw_dir,
            run_id=run_id,
            on_turn=on_turn,
        )
        merge_usage(total, usage.model_dump(), pricing="agentic")
        results.append(pr)

    total.estimated_cost_usd = merge_usage(RunUsage(), total.model_dump(), pricing="agentic").estimated_cost_usd
    return results, total


def utc_stamp() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
