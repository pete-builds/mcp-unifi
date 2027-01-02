"""One JSON writer whose output every JSON parser reads.

Python writes ``NaN``, ``Infinity`` and ``-Infinity`` as bare words. They are not
JSON: ``JSON.parse``, Go's ``encoding/json`` and most log pipelines reject the
whole document that holds one.
"""

from __future__ import annotations

import json
import math
from collections.abc import Mapping
from typing import Any


def _finite(value: Any) -> Any:
    """``value`` with every non-finite number replaced by ``None``, or by its name as a key."""
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, Mapping):
        kept: dict[Any, Any] = {}
        for k, v in value.items():
            if isinstance(k, float) and not math.isfinite(k):
                k = str(k)
                if k in kept or k in value:
                    k = f"{k}_{len(kept)}"  # new each time, so many keys stay fast
                while k in kept or k in value:
                    k += "_"
            kept[k] = _finite(v)
        return kept
    if isinstance(value, list | tuple):
        return [_finite(item) for item in value]
    return value


def dumps(value: Any, **options: Any) -> str:
    """``json.dumps`` with ``default=str``, writing ``null`` for a non-finite number."""
    try:
        return json.dumps(value, default=str, allow_nan=False, **options)
    except ValueError:
        return json.dumps(_finite(value), default=str, allow_nan=False, **options)


__all__ = ["dumps"]
