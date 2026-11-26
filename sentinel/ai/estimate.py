"""Token/cost estimation and budget caps.

Token heuristic (documented, deliberately simple and provider independent): ``3`` tokens per request +
``4`` per message + ``ceil(characters / 4)`` per message content. It tends to under-count non-ASCII text; actual
usage reported by the provider is what gets recorded. Unknown price stays unknown (``cost: null``).
"""
import math

CHARS_PER_TOKEN = 4
PER_MESSAGE = 4
PER_REQUEST = 3
MIN_OUTPUT_TOKENS = 256
MAX_ATTEMPTS = 2  # first attempt + one bounded retry on invalid JSON
HEURISTIC = "tokens = 3 + sum(4 + ceil(chars / 4)) over messages"


REASONING_LEVELS = ("off", "low", "medium", "high", "xhigh", "max")
# Extra output tokens reserved per level for hidden reasoning (documented in docs/api/ai.md).
REASONING_ALLOWANCE = {"off": 0, "low": 1024, "medium": 4096, "high": 8192, "xhigh": 16384, "max": 32768}
# Value of the ``reasoning_effort`` request parameter per level (``off``: parameter omitted). ``max`` has no separate
# OpenAI-compatible value; it sends the highest one (``xhigh``) and differs only by its larger token allowance.
REASONING_EFFORT = {"off": None, "low": "low", "medium": "medium", "high": "high", "xhigh": "xhigh", "max": "xhigh"}


def normalize_reasoning(level):
    return level if level in REASONING_LEVELS else "off"


def count_tokens(messages):
    return PER_REQUEST + sum(PER_MESSAGE + math.ceil(len(m.get("content") or "") / CHARS_PER_TOKEN) for m in messages)


def price_known(provider):
    return provider["input_per_mtok"] is not None and provider["output_per_mtok"] is not None


def cost(provider, input_tokens, output_tokens):
    """USD cost, or None when the provider's price is unknown."""
    if not price_known(provider):
        return None
    return round(input_tokens * provider["input_per_mtok"] / 1e6 + output_tokens * provider["output_per_mtok"] / 1e6, 6)


def normalize_budget(budget):
    budget = budget or {}
    return {"max_cost": budget.get("max_cost"), "max_tokens": budget.get("max_tokens")}


def output_cap(provider, mode_cap, input_tokens, budget, *, spent_tokens=0, spent_cost=0.0):
    """Largest ``max_tokens`` for the next request that keeps total usage (including earlier attempts) within the
    budget. Returns ``(cap, None)`` or ``(None, reason)`` with reason ``price_unknown`` | ``insufficient_budget``."""
    cap = provider["max_output_tokens"] if mode_cap is None else min(provider["max_output_tokens"], mode_cap)
    if budget.get("max_tokens") is not None:
        cap = min(cap, budget["max_tokens"] - spent_tokens - input_tokens)
    if budget.get("max_cost") is not None:
        if not price_known(provider):
            return None, "price_unknown"
        remaining = budget["max_cost"] - (spent_cost or 0.0) - input_tokens * provider["input_per_mtok"] / 1e6
        if provider["output_per_mtok"] > 0:
            cap = min(cap, math.floor(max(remaining, 0) * 1e6 / provider["output_per_mtok"]))
        elif remaining < 0:
            cap = 0
    if cap < MIN_OUTPUT_TOKENS:
        return None, "insufficient_budget"
    return cap, None
