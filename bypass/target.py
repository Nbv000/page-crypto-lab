"""The target adapter contract: what every consumer in ``bypass/`` needs.

Historically this was informal duck typing; it is pinned here now that
the lab has two live implementations:

* ``veil.process.ProtectedProcess`` — the portable model;
* ``native.analyst.NativeTarget``   — the live Windows layer (real page
  faults, real cross-process reads).

Everything in :mod:`bypass.recover`, :mod:`bypass.offline_image` and
:mod:`bypass.crossbuild` consumes only this shape, which is what makes
the model and the native layer interchangeable: the same harvest /
verify / rebuild / classify pipeline runs against both.

Native implementations additionally expose ``request_warm`` (make the
*target* fault the page) and ``set_phase`` (process phase control) —
the two levers a real engagement has beyond plain reads.
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable


@runtime_checkable
class TargetAdapter(Protocol):
    """The read-only analyst view of any protected target."""

    def read(self, rva: int, length: int) -> bytes:
        """Read target memory; cold pages are warmed by the target first."""
        ...

    def page_state(self, rva: int) -> str:
        """One of ``cold`` / ``warm`` / ``data`` / ``zero-mapped``."""
        ...
