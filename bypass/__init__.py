"""Analyst-side tooling: keystream recovery, offline rebuild, portability.

Every module here consumes only the *shipped file* and plaintext observed
in memory.  None of them imports the protector's keystream source.
"""

from .crossbuild import (
    CrossBuildResult,
    NOT_PORTABLE,
    PARTIAL,
    PORTABLE,
    SAME_BUILD,
    crossbuild_test,
)
from .offline_image import ImageStats, NoAccessException, OfflineImage, Run
from .recover import (
    GammaTable,
    HarvestReport,
    IntegrityError,
    TableEntry,
    VerifyReport,
    assume_plain_zero,
    harvest,
    recover_gamma,
    verify_against_process,
)

__all__ = [
    "CrossBuildResult",
    "GammaTable",
    "HarvestReport",
    "ImageStats",
    "IntegrityError",
    "NoAccessException",
    "NOT_PORTABLE",
    "OfflineImage",
    "PARTIAL",
    "PORTABLE",
    "Run",
    "SAME_BUILD",
    "TableEntry",
    "VerifyReport",
    "assume_plain_zero",
    "crossbuild_test",
    "harvest",
    "recover_gamma",
    "verify_against_process",
]
