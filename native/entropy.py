"""Shannon entropy over page-sized windows (the "static triage" pass).

Phase 0 of the methodology — map the file before touching a process —
is exactly this: split a region into page windows and look for
uniformly high entropy with sharp boundaries.  Encrypted pages sit near
8 bits/byte; shipped-plain data does not.
"""

from __future__ import annotations

import math
from typing import List


def shannon(data: bytes) -> float:
    """Entropy of ``data`` in bits per byte (0.0 .. 8.0)."""
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    total = len(data)
    entropy = 0.0
    for count in counts:
        if count:
            p = count / total
            entropy -= p * math.log2(p)
    return entropy


def page_entropies(blob: bytes, page: int = 0x1000) -> List[float]:
    """Entropy of each whole page window in ``blob``."""
    return [shannon(blob[i : i + page]) for i in range(0, len(blob) - page + 1, page)]
