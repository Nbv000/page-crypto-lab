"""Known-plaintext keystream recovery (the analyst side).

Given a *cipher page from the shipped file* and the matching *plaintext
page observed in memory*, the keystream is their XOR.  Collect enough
pairs and the scheme degrades to an offline XOR cipher.

Two rules are enforced here:

1. Pages are only harvested through **real faults**.  The analyst makes a
   read; the process's own handler decrypts the page; the resulting
   plaintext is observed.  No exception state is ever fabricated.
2. Recovered entries carry a ``verified`` flag.  Entries based on an
   assumption ("this RW page probably reads as zeros") enter the table
   with ``verified=False`` and are never silently treated as ground truth.
"""

from __future__ import annotations

import hashlib
import json
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence

from veil.packer import PAGE, PackedImage, PageKind
from veil.process import ProtectedProcess, UnrecoverableFault

TABLE_BIN = "table.bin"
MANIFEST = "manifest.json"


class IntegrityError(Exception):
    """Fail-closed integrity gate: the table does not match its manifest."""


def recover_gamma(cipher: bytes, plain: bytes) -> bytes:
    """Known-plaintext recovery: keystream = cipher XOR observed plain."""
    if len(cipher) != len(plain):
        raise ValueError("cipher/plain length mismatch")
    return bytes(a ^ b for a, b in zip(cipher, plain))


@dataclass
class TableEntry:
    page: int
    rva: int
    verified: bool


@dataclass
class HarvestReport:
    attempted: int = 0
    recovered: int = 0
    verified: int = 0
    zero_mapped: int = 0
    unrecoverable: int = 0


@dataclass
class VerifyReport:
    matched: int = 0
    mismatched: int = 0
    skipped: int = 0


class GammaTable:
    """Recovered per-page keystreams with a fail-closed on-disk format."""

    FORMAT = 1

    def __init__(self) -> None:
        self._gamma: Dict[int, bytes] = {}
        self._entries: Dict[int, TableEntry] = {}

    # -- accessors -----------------------------------------------------

    def add(self, page: int, rva: int, gamma: bytes, *, verified: bool) -> None:
        if not gamma:
            raise ValueError("empty gamma")
        self._gamma[page] = gamma
        self._entries[page] = TableEntry(page=page, rva=rva, verified=verified)

    def gamma_for(self, page: int) -> Optional[bytes]:
        return self._gamma.get(page)

    def entry(self, page: int) -> Optional[TableEntry]:
        return self._entries.get(page)

    def pages(self) -> List[int]:
        return sorted(self._gamma)

    def verified_pages(self) -> List[int]:
        return sorted(p for p, e in self._entries.items() if e.verified)

    def __len__(self) -> int:
        return len(self._gamma)

    def coverage(self, total_pages: int) -> float:
        if total_pages <= 0:
            return 0.0
        return len(self._gamma) / total_pages

    # -- persistence ----------------------------------------------------

    def save(self, directory: Path, *, source_file_digest: str = "") -> Path:
        """Write ``table.bin`` + ``manifest.json`` (sha256-gated)."""
        directory = Path(directory)
        directory.mkdir(parents=True, exist_ok=True)
        blob = bytearray()
        for page in self.pages():
            gamma = self._gamma[page]
            blob += struct.pack("<II", page, len(gamma))
            blob += gamma
        digest = hashlib.sha256(bytes(blob)).hexdigest()
        manifest = {
            "format": self.FORMAT,
            "page_size": PAGE,
            "sha256_bin": digest,
            "source_file_digest": source_file_digest,
            "entries": [
                {"page": e.page, "rva": e.rva, "verified": e.verified}
                for e in (self._entries[p] for p in self.pages())
            ],
        }
        (directory / TABLE_BIN).write_bytes(bytes(blob))
        (directory / MANIFEST).write_text(json.dumps(manifest, indent=2))
        return directory

    @classmethod
    def load(
        cls,
        directory: Path,
        *,
        expect_file_digest: Optional[str] = None,
    ) -> "GammaTable":
        """Load and verify; any mismatch raises :class:`IntegrityError`."""
        directory = Path(directory)
        blob = (directory / TABLE_BIN).read_bytes()
        manifest = json.loads((directory / MANIFEST).read_text())
        if manifest.get("format") != cls.FORMAT:
            raise IntegrityError(f"unsupported table format {manifest.get('format')!r}")
        if hashlib.sha256(blob).hexdigest() != manifest.get("sha256_bin"):
            raise IntegrityError("table.bin digest does not match manifest")
        if expect_file_digest is not None:
            recorded = manifest.get("source_file_digest", "")
            if recorded != expect_file_digest:
                raise IntegrityError(
                    "table was recovered from a different file (sha-gate)"
                )
        table = cls()
        entries = {e["page"]: e for e in manifest.get("entries", [])}
        offset = 0
        while offset < len(blob):
            if offset + 8 > len(blob):
                raise IntegrityError("truncated table.bin")
            page, length = struct.unpack_from("<II", blob, offset)
            offset += 8
            if offset + length > len(blob):
                raise IntegrityError("truncated table.bin")
            gamma = blob[offset : offset + length]
            offset += length
            meta = entries.get(page, {})
            table.add(
                page,
                meta.get("rva", page * PAGE),
                gamma,
                verified=bool(meta.get("verified", False)),
            )
        if len(table) != len(entries):
            raise IntegrityError("manifest entries and table.bin disagree")
        return table


def _encrypted_pages(packed: PackedImage) -> List[int]:
    return [p.index for p in packed.pages if p.encrypted]


def harvest(
    process: ProtectedProcess,
    packed: PackedImage,
    table: GammaTable,
    *,
    pages: Optional[Sequence[int]] = None,
) -> HarvestReport:
    """Recover keystream pages by making the process warm them itself.

    For every target page: perform a *real* read (the access fault runs
    the process's own decryptor), take the plaintext it produced, XOR it
    with the shipped cipher page.  The target does the decryption; we
    only collect the result.
    """
    report = HarvestReport()
    targets = list(pages) if pages is not None else _encrypted_pages(packed)
    for page in sorted(targets):
        record = packed.pages[page]
        if record.kind is PageKind.DATA:
            continue
        report.attempted += 1
        if process.page_state(record.rva) == "zero-mapped":
            report.zero_mapped += 1
            continue
        try:
            plain = process.read(record.rva, PAGE)
        except UnrecoverableFault:
            report.unrecoverable += 1
            continue
        gamma = recover_gamma(record.cipher, plain)
        table.add(page, record.rva, gamma, verified=True)
        report.recovered += 1
        report.verified += 1
    return report


def assume_plain_zero(
    packed: PackedImage,
    table: GammaTable,
    *,
    pages: Sequence[int],
) -> int:
    """Add *unverified* entries under the "memory reads zero" hypothesis.

    Mirrors real practice: entries whose plaintext was never observed are
    kept, but flagged so consumers can tell ground truth from assumption.
    Pages already recovered are left untouched.
    """
    added = 0
    for page in pages:
        record = packed.pages[page]
        if not record.encrypted or table.entry(page) is not None:
            continue
        table.add(page, record.rva, bytes(record.cipher), verified=False)
        added += 1
    return added


def verify_against_process(
    process: ProtectedProcess,
    packed: PackedImage,
    table: GammaTable,
) -> VerifyReport:
    """Cross-check a table on an independent process of the same file.

    Byte-exact agreement on a second process turns "we recovered a table"
    into "the keystream is a deterministic function of the page offset,
    not of the run".  It also catches wrong-phase and wrong-build tables.
    """
    report = VerifyReport()
    for page in table.pages():
        record = packed.pages[page]
        try:
            plain = process.read(record.rva, PAGE)
        except UnrecoverableFault:
            report.skipped += 1
            continue
        fresh = recover_gamma(record.cipher, plain)
        if fresh == table.gamma_for(page):
            report.matched += 1
        else:
            report.mismatched += 1
    return report
