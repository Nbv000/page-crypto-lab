"""End-to-end demo of the lab: protect, analyze, recover, rebuild, classify.

Run from the repository root:

    python examples/demo.py

The demo walks the route a real analysis takes — cold-page faults,
known-plaintext recovery, an independent cross-check, an offline rebuild,
the state-page pitfall, and a cross-build portability classification —
against a fully synthetic target.
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path
from typing import Callable, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from bypass.crossbuild import crossbuild_test
from bypass.offline_image import NoAccessException, OfflineImage
from bypass.recover import (
    GammaTable,
    IntegrityError,
    harvest,
    verify_against_process,
)
from veil.keystream import GammaSource
from veil.packer import PAGE, pack
from veil.process import ProtectedProcess, UnrecoverableFault
from veil.synth import synth_module

N_PAGES = 96
DATA_PAGES = {88, 89, 90, 91}
STATE_PAGES = {92, 93, 94, 95}
OUTSIDE = {87}  # one page the decryptor does not own (residual set)


def section(title: str) -> None:
    print("\n" + "=" * 72)
    print(title)


def provider(proc: ProtectedProcess) -> Callable[[int], Optional[bytes]]:
    """Plaintext sample from a live process, for cross-build classification."""

    def plain(page: int) -> Optional[bytes]:
        try:
            return proc.read(page * PAGE, PAGE)
        except UnrecoverableFault:
            return None

    return plain


def main() -> int:
    # ------------------------------------------------------------------
    section("[1] synthetic module and packed file")
    raw = synth_module(N_PAGES, b"demo-module/v1")
    gamma = GammaSource(b"demo-nonce", b"build-alpha", build_bound=True)
    packed = pack(raw, gamma, data_pages=DATA_PAGES, state_pages=STATE_PAGES)
    encrypted = sum(1 for p in packed.pages if p.encrypted)
    print(f"module: {N_PAGES} pages ({encrypted} encrypted, "
          f"{N_PAGES - encrypted} plain data)")
    print(f"shipped file digest: {packed.file_digest()[:16]}...")

    # ------------------------------------------------------------------
    section("[2] protected process: cold pages fault into the decryptor")
    proc = ProtectedProcess(packed, gamma, outside_decryptor=OUTSIDE)
    first = proc.read(2 * PAGE, 16)
    print(f"read rva 0x{2 * PAGE:x} while cold -> {len(first)} bytes, "
          f"{proc.fault_count} fault handled (decrypt + flip readable)")
    proc.read(2 * PAGE, 16)
    print(f"re-read the same page -> faults stay at {proc.fault_count} "
          "(page stays warm)")

    # ------------------------------------------------------------------
    section("[3] keystream harvest: REAL faults, no fabricated exception state")
    table = GammaTable()
    boot = harvest(proc, packed, table)
    print(f"boot-phase harvest: {boot.recovered} pages recovered, "
          f"{boot.unrecoverable} outside the decryptor's domain, "
          f"{boot.zero_mapped} zero-mapped (skipped)")
    fresh = ProtectedProcess(packed, gamma, outside_decryptor=OUTSIDE)
    fresh.set_phase(ProtectedProcess.RUN)
    cross = verify_against_process(fresh, packed, table)
    print(f"independent-process cross-check: {cross.matched}/"
          f"{cross.matched + cross.mismatched} pages byte-exact")
    print("-> the keystream is a function of the page offset, not of the run")

    # ------------------------------------------------------------------
    section("[4] pitfall: state pages are zero-mapped until the process runs")
    proc.set_phase(ProtectedProcess.RUN)
    tail = harvest(proc, packed, table, pages=sorted(STATE_PAGES))
    print(f"run-phase harvest: +{tail.recovered} state pages "
          f"({tail.attempted} attempted, {tail.zero_mapped} zero-mapped now)")

    # ------------------------------------------------------------------
    section("[5] offline rebuild: shipped file + recovered table")
    image = OfflineImage(packed, table)
    stats = image.stats()
    print(f"ledger: {stats.recovered_verified} verified pages, "
          f"{stats.noaccess} noaccess -> {stats.encrypted_coverage:.1%} "
          f"of encrypted pages readable offline")
    matched, mismatched = image.matches_process(proc)
    print(f"byte-exact vs the live process: {matched} matched, "
          f"{mismatched} mismatched")
    try:
        image.read(next(iter(OUTSIDE)) * PAGE, 4)
    except NoAccessException as exc:
        print(f"residual gap kept honest: {exc}")

    # ------------------------------------------------------------------
    section("[6] cross-build classification of the recovered table")
    raw_v2 = synth_module(N_PAGES, b"demo-module/v2")
    gamma_v2 = GammaSource(b"demo-nonce", b"build-beta", build_bound=True)
    packed_v2 = pack(raw_v2, gamma_v2, data_pages=DATA_PAGES,
                     state_pages=STATE_PAGES)
    proc_v2 = ProtectedProcess(packed_v2, gamma_v2, outside_decryptor=OUTSIDE)
    proc_v2.set_phase(ProtectedProcess.RUN)
    res = crossbuild_test(packed, table, packed_v2, provider(proc_v2))
    print(f"build-bound rebuild : {res}")

    with tempfile.TemporaryDirectory() as tmp:
        table.save(Path(tmp), source_file_digest=packed.file_digest())
        try:
            GammaTable.load(Path(tmp), expect_file_digest=packed_v2.file_digest())
        except IntegrityError:
            print("sha-gate            : refuses the old table for a new file "
                  "(fail-closed)")

    table_v2 = GammaTable()
    rep_v2 = harvest(proc_v2, packed_v2, table_v2)
    image_v2 = OfflineImage(packed_v2, table_v2)
    print(f"re-harvest on new   : {rep_v2.recovered} pages, "
          f"{image_v2.stats().encrypted_coverage:.1%} of encrypted pages "
          "readable again")

    gamma_pos = GammaSource(b"demo-nonce")  # position-bound family
    pos_old = pack(raw, gamma_pos, data_pages=DATA_PAGES, state_pages=STATE_PAGES)
    pos_new = pack(raw_v2, gamma_pos, data_pages=DATA_PAGES, state_pages=STATE_PAGES)
    pos_old_proc = ProtectedProcess(pos_old, gamma_pos, outside_decryptor=OUTSIDE)
    pos_old_proc.set_phase(ProtectedProcess.RUN)
    pos_table = GammaTable()
    harvest(pos_old_proc, pos_old, pos_table)
    pos_new_proc = ProtectedProcess(pos_new, gamma_pos, outside_decryptor=OUTSIDE)
    pos_new_proc.set_phase(ProtectedProcess.RUN)
    res_pos = crossbuild_test(pos_old, pos_table, pos_new, provider(pos_new_proc))
    print(f"position-bound      : {res_pos}")

    override = {p: gamma.gamma(p, PAGE) for p in range(44) if p not in DATA_PAGES}
    mixed = pack(raw_v2, gamma_v2, data_pages=DATA_PAGES, state_pages=STATE_PAGES,
                 gamma_override=override)
    mixed_proc = ProtectedProcess(mixed, gamma_v2, outside_decryptor=OUTSIDE)
    mixed_proc.set_phase(ProtectedProcess.RUN)
    res_mixed = crossbuild_test(packed, table, mixed, provider(mixed_proc))
    print(f"mixed rotation      : {res_mixed}")

    # ------------------------------------------------------------------
    section("[7] summary")
    print(f"* protection reduced to an offline XOR cipher for "
          f"{stats.encrypted_coverage:.1%} of encrypted pages, "
          "with zero key material extracted")
    print("* the process itself did all the decryption "
          f"({boot.recovered + tail.recovered + rep_v2.recovered} pages across "
          "harvests) — every fault was real")
    print("* assumptions (if any) are flagged in the ledger, never silently "
          "mixed with verified pages")
    print("* rebuild handling is a classification, not a guess: "
          "portable / not-portable / partial, behind a sha-gate")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
