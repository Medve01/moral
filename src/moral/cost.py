"""Rough USD cost estimates for Claude Fable 5.2 batch usage.

Cache hits are probabilistic; estimates should be treated as approximate.
Prices are placeholders for MVP logging — update when billing tables change.
"""

from __future__ import annotations

from moral.schemas import RunUsage

# Approximate Claude API batch-discounted rates (USD per MTok) — MVP placeholders
INPUT_PER_MTOk = 1.25 * 0.5  # batch ~50% off illustrative
OUTPUT_PER_MTOk = 10.0 * 0.5
CACHE_WRITE_PER_MTOk = 1.25 * 1.25 * 0.5  # cache write premium illustrative
CACHE_READ_PER_MTOk = 1.25 * 0.1 * 0.5


def estimate_cost_usd(usage: RunUsage) -> float:
    cost = 0.0
    cost += (usage.input_tokens / 1_000_000) * INPUT_PER_MTOk
    cost += (usage.output_tokens / 1_000_000) * OUTPUT_PER_MTOk
    cost += (usage.cache_creation_tokens / 1_000_000) * CACHE_WRITE_PER_MTOk
    cost += (usage.cache_read_tokens / 1_000_000) * CACHE_READ_PER_MTOk
    return round(cost, 6)


def merge_usage(total: RunUsage, piece: dict) -> RunUsage:
    total.input_tokens += int(piece.get("input_tokens") or 0)
    total.output_tokens += int(piece.get("output_tokens") or 0)
    total.cache_creation_tokens += int(
        piece.get("cache_creation_input_tokens")
        or piece.get("cache_creation_tokens")
        or 0
    )
    total.cache_read_tokens += int(
        piece.get("cache_read_input_tokens") or piece.get("cache_read_tokens") or 0
    )
    total.estimated_cost_usd = estimate_cost_usd(total)
    return total
