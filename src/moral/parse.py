"""Parse model JSON envelopes with fence stripping and resilience."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from moral.schemas import DiscoveryEnvelope, PassResult, VerifyEnvelope

_FENCE_RE = re.compile(r"^```(?:json)?\s*\n?(.*?)\n?```\s*$", re.DOTALL | re.IGNORECASE)


def strip_markdown_fences(text: str) -> str:
    text = text.strip()
    m = _FENCE_RE.match(text)
    if m:
        return m.group(1).strip()
    # Also handle leading fence without full match
    if text.startswith("```"):
        lines = text.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        return "\n".join(lines).strip()
    return text


def extract_text_blocks(content: Any) -> str:
    """Select text content blocks from a Messages API response content list."""
    if isinstance(content, str):
        return content
    parts: list[str] = []
    if isinstance(content, list):
        for block in content:
            if isinstance(block, dict):
                if block.get("type") == "text":
                    parts.append(str(block.get("text", "")))
            else:
                btype = getattr(block, "type", None)
                if btype == "text":
                    parts.append(str(getattr(block, "text", "")))
    return "\n".join(parts)


def save_raw(raw_dir: Path, batch_id: str, pass_id: str, text: str) -> Path:
    dest = raw_dir / batch_id
    dest.mkdir(parents=True, exist_ok=True)
    path = dest / f"{pass_id}.txt"
    path.write_text(text, encoding="utf-8")
    return path


def parse_discovery(
    pass_id: str,
    text: str,
    *,
    stop_reason: str | None,
    max_findings: int,
    raw_dir: Path | None = None,
    batch_id: str | None = None,
) -> PassResult:
    result = PassResult(pass_id=pass_id, kind="discovery", raw_text=text)
    if stop_reason in ("refusal", "max_tokens"):
        result.incomplete = True
        result.incomplete_reason = stop_reason
        if raw_dir and batch_id:
            save_raw(raw_dir, batch_id, pass_id, text or "")
        return result

    cleaned = strip_markdown_fences(text or "")
    try:
        data = json.loads(cleaned)
        env = DiscoveryEnvelope.model_validate(data)
    except (json.JSONDecodeError, ValidationError, TypeError) as e:
        result.incomplete = True
        result.incomplete_reason = f"parse_error:{e}"
        if raw_dir and batch_id:
            save_raw(raw_dir, batch_id, pass_id, text or "")
        return result

    findings = list(env.findings)
    if len(findings) > max_findings:
        # Keep top severities
        from moral.schemas import SEVERITY_ORDER, CONFIDENCE_ORDER

        findings.sort(
            key=lambda f: (SEVERITY_ORDER[f.severity], CONFIDENCE_ORDER[f.confidence]),
            reverse=True,
        )
        findings = findings[:max_findings]
        result.incomplete = True
        result.incomplete_reason = "truncated"
    result.findings = findings
    return result


def parse_verify(
    pass_id: str,
    text: str,
    *,
    stop_reason: str | None,
    raw_dir: Path | None = None,
    batch_id: str | None = None,
) -> PassResult:
    result = PassResult(pass_id=pass_id, kind="verify", raw_text=text)
    if stop_reason in ("refusal", "max_tokens"):
        result.incomplete = True
        result.incomplete_reason = stop_reason
        if raw_dir and batch_id:
            save_raw(raw_dir, batch_id, pass_id, text or "")
        return result

    cleaned = strip_markdown_fences(text or "")
    try:
        data = json.loads(cleaned)
        env = VerifyEnvelope.model_validate(data)
    except (json.JSONDecodeError, ValidationError, TypeError) as e:
        result.incomplete = True
        result.incomplete_reason = f"parse_error:{e}"
        if raw_dir and batch_id:
            save_raw(raw_dir, batch_id, pass_id, text or "")
        return result

    result.verdicts = list(env.verdicts)
    return result
