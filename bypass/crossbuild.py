"""Cross-build portability classification for a recovered keystream table.

A table recovered from one shipped file may or may not decrypt the next
one.  Classifying that is a property of the scheme, not a guess: compare
the old table's decryption of the new file against a *small* plaintext
sample from the new build, and apply an explicit threshold.

Verdicts and what they prescribe:

* ``same-build``   — identical files; nothing to port.
* ``portable``     — keystream keys on page offset only; reuse the table.
* ``not-portable`` — keystream rotates with build identity; re-harvest.
* ``partial``      — some pages kept their stream; patch by anchors.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Optional

from veil.packer import PackedImage

from .recover import GammaTable

PORTABLE = "portable"
NOT_PORTABLE = "not-portable"
PARTIAL = "partial"
SAME_BUILD = "same-build"

_THRESHOLD_PORTABLE = 0.99
_THRESHOLD_USELESS = 0.10


@dataclass
class CrossBuildResult:
    verdict: str
    pages_compared: int
    pages_matched: int
    match_ratio: float
    note: str

    def __str__(self) -> str:  # pragma: no cover - display helper
        return (
            f"{self.verdict}: {self.pages_matched}/{self.pages_compared} pages "
            f"match ({self.match_ratio:.1%}) — {self.note}"
        )


def crossbuild_test(
    old_packed: PackedImage,
    table: GammaTable,
    new_packed: PackedImage,
    new_plain_provider: Callable[[int], Optional[bytes]],
) -> CrossBuildResult:
    """Classify whether a recovered table decrypts a new build.

    ``new_plain_provider(page)`` returns ground-truth plaintext for the
    new build, or ``None`` when the page is unavailable.  In practice a
    handful of pages warmed on the new process is enough; the
    classification itself stays offline.
    """
    if old_packed.file_digest() == new_packed.file_digest():
        return CrossBuildResult(
            SAME_BUILD, 0, 0, 1.0, "identical shipped files; nothing to port"
        )
    if len(table) == 0:
        raise ValueError("cannot classify with an empty keystream table")

    compared = matched = 0
    for page in table.pages():
        if page >= len(new_packed.pages):
            continue
        record = new_packed.pages[page]
        if not record.encrypted:
            continue
        plain_ref = new_plain_provider(page)
        if plain_ref is None:
            continue
        gamma = table.gamma_for(page)
        decrypted = bytes(a ^ b for a, b in zip(record.cipher, gamma))
        compared += 1
        if decrypted == plain_ref:
            matched += 1

    if compared == 0:
        return CrossBuildResult(
            NOT_PORTABLE, 0, 0, 0.0, "no comparable pages sampled"
        )
    ratio = matched / compared
    if ratio >= _THRESHOLD_PORTABLE:
        verdict, note = PORTABLE, "old table decrypts the new build; reuse it"
    elif ratio < _THRESHOLD_USELESS:
        verdict, note = NOT_PORTABLE, "keystream rotated per build; re-harvest"
    else:
        verdict, note = PARTIAL, "partial keystream reuse; patch by anchors"
    return CrossBuildResult(verdict, compared, matched, ratio, note)
