"""What one model call cost, for the mandate's per-run cost limit.

Prices are US dollars per million tokens, from the provider's published list.
``BYOAI_PRICE_TABLE`` names a JSON file that adds or replaces entries::

    {"my-model": {"input": 0.5, "output": 1.5, "cache_read": 0.05,
                  "cache_write": 0.625, "cache_write_1h": 1.0}}

Only ``input`` and ``output`` are required. A model that is not listed has no
known price, so its cost is infinite: under a cost limit the proxy refuses the
run's tool calls until the model is added to the file.
"""

from __future__ import annotations

import json
import logging
import math
import os
import re
from collections.abc import Mapping
from functools import lru_cache
from typing import Any

log = logging.getLogger(__name__)

PRICE_TABLE_ENV = "BYOAI_PRICE_TABLE"


def _price(inp: float, out: float, cache_read: float | None = None) -> dict[str, float]:
    return {
        "input": inp,
        "output": out,
        "cache_read": inp * 0.1 if cache_read is None else cache_read,
        "cache_write": inp * 1.25,
        "cache_write_1h": inp * 2,
    }


DEFAULT_PRICES: dict[str, dict[str, float]] = {
    "claude-fable-5-2": _price(8, 40, 0.20),
    "claude-fable-5-1": _price(10, 50),
    "claude-fable-5": _price(10, 50),
    "claude-opus-5-6": _price(4, 20, 0.20),
    "claude-opus-5-5": _price(4, 20, 0.20),
    "claude-opus-5": _price(5, 25),
    "claude-opus-4-8": _price(5, 25),
    "claude-opus-4-7": _price(5, 25),
    "claude-opus-4-6": _price(5, 25),
    "claude-sonnet-5-6": _price(2, 10, 0.10),
    "claude-sonnet-5-5": _price(2, 10, 0.10),
    "claude-sonnet-5": _price(2, 10),
    "claude-sonnet-4-6": _price(3, 15),
    "claude-haiku-5-5": _price(0.10, 0.50),
    "claude-haiku-4-5": _price(1, 5),
}

#: Claude Haiku 5.5 charges more for a prompt over this many tokens.
_HAIKU_LONG_PROMPT = 100_000
_HAIKU_LONG_PRICE = _price(0.50, 2.50)


def _rate(value: Any) -> float:
    rate = float(value)
    if not math.isfinite(rate) or rate < 0:
        raise ValueError(f"not a price: {value!r}")
    return rate


@lru_cache(maxsize=4)
def price_table(path: str = "") -> dict[str, dict[str, float]]:
    """The defaults, with the entries of the file at ``path`` over them. A file
    that cannot be read is logged and ignored. Read once per process."""
    table = dict(DEFAULT_PRICES)
    if not path:
        return table
    try:
        with open(path, encoding="utf-8") as fh:
            for model, entry in json.load(fh).items():
                price = _price(_rate(entry["input"]), _rate(entry["output"]))
                price.update({k: _rate(v) for k, v in entry.items() if k in price})
                table[model] = price
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        log.warning("byoai: cannot read %s=%s (%s); using the built-in prices",
                    PRICE_TABLE_ENV, path, exc)
        return dict(DEFAULT_PRICES)
    return table


@lru_cache(maxsize=64)
def _warn_unknown(model: str) -> None:
    log.warning(
        "byoai: no price for model %r, so a run with a cost limit has its tool calls refused. "
        "Add it in the file named by %s.", model, PRICE_TABLE_ENV,
    )


def _tokens(usage: Mapping[str, Any], key: str) -> int:
    value = usage.get(key)
    return value if isinstance(value, int) and value > 0 else 0


def cost_usd(model: str | None, usage: Mapping[str, Any] | None) -> float:
    """Cost of one response from its Anthropic-shaped ``usage`` block; infinite
    for a model with no price."""
    if not isinstance(usage, Mapping):
        return 0.0
    name = str(model or "")
    table = price_table(os.getenv(PRICE_TABLE_ENV, ""))
    base = re.sub(r"[-@]\d{8}$", "", name)  # a dated id costs what its model does
    price = table.get(name) or table.get(base)

    fresh = _tokens(usage, "input_tokens")
    read = _tokens(usage, "cache_read_input_tokens")
    write = _tokens(usage, "cache_creation_input_tokens")
    split = usage.get("cache_creation")
    hour = min(write, _tokens(split, "ephemeral_1h_input_tokens")) if isinstance(split, Mapping) else 0

    if price is None:
        _warn_unknown(name)
        return math.inf
    elif price is DEFAULT_PRICES["claude-haiku-5-5"] and fresh + read + write > _HAIKU_LONG_PROMPT:
        price = _HAIKU_LONG_PRICE

    # Fast mode is listed at twice the standard rate on every model that has it.
    speed = 2 if usage.get("speed") == "fast" else 1
    return speed * (
        fresh * price["input"]
        + _tokens(usage, "output_tokens") * price["output"]
        + read * price["cache_read"]
        + (write - hour) * price["cache_write"]
        + hour * price["cache_write_1h"]
    ) / 1_000_000
