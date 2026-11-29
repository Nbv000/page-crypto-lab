"""veil — a toy page-granular code protector.

This package models the *vendor side* of a page-level protection scheme:

* ``keystream`` — deterministic per-page keystream generation,
* ``packer``    — page-wise encryption of a module image at rest,
* ``process``   — a simulated protected process whose cold pages fault
  into an on-demand decryptor.

Everything here is synthetic and self-contained: no real binaries, no
platform APIs.  It exists so the ``bypass`` package (the analyst side)
can be developed, tested and demonstrated against a well-defined target.
"""

from .keystream import GammaSource
from .packer import PAGE, PackedImage, PageKind, Page, pack, unpack
from .process import ColdPageFault, ProtectedProcess, UnrecoverableFault
from .synth import synth_module

__all__ = [
    "PAGE",
    "ColdPageFault",
    "GammaSource",
    "PackedImage",
    "Page",
    "PageKind",
    "ProtectedProcess",
    "UnrecoverableFault",
    "pack",
    "synth_module",
    "unpack",
]
