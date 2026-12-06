"""End-to-end native demo: the methodology run against real page faults.

Run from the repository root (Windows, 64-bit Python)::

    python examples/native_demo.py

Same route as ``examples/demo.py``, but nothing here is simulated at the
mechanism level: the "shipped file" is a real PE on disk, the protected
region is a ``VirtualAlloc`` block whose encrypted pages are
``PAGE_NOACCESS``, decryption happens in a genuine vectored exception
handler registered with ``AddVectoredExceptionHandler``, every warm is a
real access violation raised by the target's own thread, and the
plaintext is read from *another process* with ``ReadProcessMemory``.
The numbers printed at the end are measured on this machine, not
asserted.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import statistics
import sys
import tempfile
import time
from pathlib import Path
from typing import Callable, Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from bypass.crossbuild import crossbuild_test
from bypass.offline_image import NoAccessException, OfflineImage
from bypass.recover import (
    GammaTable,
    HarvestReport,
    IntegrityError,
    harvest,
    verify_against_process,
)
from native import pe
from native.analyst import NativeTarget
from native.entropy import page_entropies
from veil.keystream import GammaSource
from veil.packer import PAGE, pack
from veil.process import UnrecoverableFault
from veil.synth import synth_module

N_PAGES = 96
DATA_PAGES = {88, 89, 90, 91}
STATE_PAGES = {92, 93, 94, 95}
OUTSIDE = {87}        # one page the decryptor does not own (residual)
MIXED_OLD_PAGES = 44  # pages kept on the old stream in the "mixed" build

OUT_DIR = Path(__file__).resolve().parents[1] / "examples" / "out"


def section(title: str) -> None:
    print("\n" + "=" * 72)
    print(title)


def low_entropy_payload(size: int) -> bytes:
    """Readable-ish RW data, so static triage sees a real contrast."""
    pattern = b"page-crypto-lab plain data page  "
    return (pattern * (size // len(pattern) + 1))[:size]


def build_pe(directory: Path, raw: bytes, gamma: GammaSource, *,
             name: str, gamma_override: Optional[Dict[int, bytes]] = None):
    """Pack a module and emit the shipped PE for it."""
    packed = pack(raw, gamma, data_pages=DATA_PAGES,
                  state_pages=STATE_PAGES, gamma_override=gamma_override)
    path = pe.emit(directory / name, packed, data_pages=DATA_PAGES,
                   state_pages=STATE_PAGES, outside_pages=OUTSIDE)
    return path, pe.pe_image(path)


def provider(target: NativeTarget) -> Callable[[int], Optional[bytes]]:
    """Plaintext sample from a live target, for cross-build classification."""

    def plain(page: int) -> Optional[bytes]:
        try:
            return target.read(page * PAGE, PAGE)
        except UnrecoverableFault:
            return None

    return plain


def warm_latencies_us(target: NativeTarget) -> List[int]:
    return [int(e["dur_us"]) for e in target.events
            if e.get("event") == "ack" and e.get("cmd") == "warm"
            and e.get("ok") and not e.get("already_warm")]


def stats_line(values: List[int]) -> str:
    if not values:
        return "n/a"
    return (f"min {min(values)} / median {statistics.median(values):.0f} / "
            f"p95 {statistics.quantiles(values, n=20)[18] if len(values) >= 20 else max(values)} / "
            f"max {max(values)} us")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pages", type=int, default=N_PAGES)
    parser.add_argument("--out", type=Path, default=OUT_DIR)
    args = parser.parse_args()
    n_pages = args.pages

    report: Dict[str, object] = {
        "env": {
            "platform": platform.platform(),
            "machine": platform.machine(),
            "python": sys.version.split()[0],
            "cpus": os.cpu_count(),
        }
    }
    workdir = Path(tempfile.mkdtemp(prefix="pcl_native_"))
    data = DATA_PAGES
    state = STATE_PAGES

    # ------------------------------------------------------------------
    section("[1] shipped file: a real PE with an encrypted .text")
    raw = bytearray(synth_module(n_pages, b"native-demo/v1"))
    for page in data:  # plain RW data, low entropy — triage must see it
        raw[page * PAGE:(page + 1) * PAGE] = low_entropy_payload(PAGE)
    raw = bytes(raw)
    gamma = GammaSource(b"native-demo-nonce", b"build-alpha", build_bound=True)
    pe_path, image = build_pe(workdir, raw, gamma, name="target-alpha.exe")
    parsed = pe.parse(pe_path)
    entropies = page_entropies(image.cipher_blob())
    encrypted_entropies = [e for i, e in enumerate(entropies)
                           if i not in data]
    print(f"module: {n_pages} pages ({n_pages - len(data)} encrypted, "
          f"{len(data)} plain data)")
    print(f"file: {pe_path.name}  machine=AMD64  entry=0x"
          f"{parsed.entry_rva:x}  sections="
          + ", ".join(f"{s.name}(va 0x{s.virtual_address:x}, "
                      f"vsize 0x{s.virtual_size:x})" for s in parsed.sections))
    print(f"static triage: encrypted page entropy median "
          f"{statistics.median(encrypted_entropies):.2f} bits/byte, "
          f"data pages {min(entropies[i] for i in data):.2f} — "
          "page-granular crypto, not compression")
    digest = image.file_digest()
    print(f"file digest (build identity): {digest[:16]}...")
    report["file"] = {
        "name": pe_path.name, "sha256": digest, "n_pages": n_pages,
        "entropy_median_encrypted": round(statistics.median(encrypted_entropies), 3),
    }

    # ------------------------------------------------------------------
    section("[2] live target: cold pages are PAGE_NOACCESS, outside reads fail")
    target = NativeTarget.launch(pe_path, nonce_hex=gamma.module_nonce.hex(),
                                 build_id=b"build-alpha", build_bound=True,
                                 image=image)
    print(f"host pid {target.proc.pid}, region base 0x{target.base:x} "
          "(base discovered from the host's ready line, not assumed)")
    page_rva = 2 * PAGE
    cold_state = target.page_state(page_rva)
    cold_bytes, cold_err = target.raw_read(page_rva, 16)
    print(f"VirtualQueryEx on a cold page -> {cold_state} "
          "(PAGE_NOACCESS, committed)")
    err_name = {299: "PARTIAL_COPY"}.get(cold_err, str(cold_err))
    print(f"ReadProcessMemory on the same page -> ERROR_{err_name}")
    print("-> the kernel copy path never runs the target's handler: "
          "an outside read cannot warm anything (ledger N1)")
    report["cold_read"] = {"state": cold_state, "winerror": cold_err}

    # ------------------------------------------------------------------
    section("[3] keystream harvest: the target faults its own pages")
    table = GammaTable()
    started = time.perf_counter()
    boot: HarvestReport = harvest(target, image, table)
    harvest_s = time.perf_counter() - started
    latencies = warm_latencies_us(target)
    print(f"boot-phase harvest: {boot.recovered} pages recovered, "
          f"{boot.unrecoverable} outside the decryptor's domain, "
          f"{boot.zero_mapped} zero-mapped (skipped)")
    print(f"warm latency (fault -> decrypt -> resume, in-target): "
          f"{stats_line(latencies)}")
    print(f"throughput: {boot.recovered} pages faulted+read in "
          f"{harvest_s:.2f} s ({boot.recovered / harvest_s:.0f} pages/s)")
    sample = next((e for e in target.events if e.get("cmd") == "warm"
                   and e.get("ok") and not e.get("already_warm")), None)
    if sample:
        print(f"one warm ack, verbatim: {json.dumps(sample)}")
    report["harvest"] = {
        "recovered": boot.recovered, "unrecoverable": boot.unrecoverable,
        "zero_mapped": boot.zero_mapped, "wall_s": round(harvest_s, 3),
        "pages_per_s": round(boot.recovered / harvest_s, 1),
        "warm_latency_us": {
            "min": min(latencies), "median": statistics.median(latencies),
            "max": max(latencies), "n": len(latencies),
        },
    }

    # handle revocation tolerance: drop the handle mid-flight
    target.drop_handle()
    probe = target.read(2 * PAGE, 16)
    print(f"handle dropped mid-run -> next read reopens and succeeds "
          f"({len(probe)} bytes; reopen+retry path exercised)")

    # ------------------------------------------------------------------
    section("[4] determinism: an independent process of the same file")
    target_b = NativeTarget.launch(pe_path,
                                   nonce_hex=gamma.module_nonce.hex(),
                                   build_id=b"build-alpha",
                                   build_bound=True, image=image)
    target_b.set_phase("run")
    cross = verify_against_process(target_b, image, table)
    print(f"independent-process cross-check: {cross.matched}/"
          f"{cross.matched + cross.mismatched} pages byte-exact")
    print("-> the keystream is a function of the page offset, not of the run")
    report["verify"] = {"matched": cross.matched,
                        "mismatched": cross.mismatched,
                        "skipped": cross.skipped}
    target_b.close()

    # ------------------------------------------------------------------
    section("[5] pitfall: state pages are zero-mapped until the process runs")
    target.set_phase("run")
    tail: HarvestReport = harvest(target, image, table,
                                  pages=sorted(STATE_PAGES))
    print(f"run-phase harvest: +{tail.recovered} state pages "
          f"({tail.attempted} attempted, {tail.zero_mapped} zero-mapped now)")
    report["state_harvest"] = {"recovered": tail.recovered}

    # ------------------------------------------------------------------
    section("[6] offline rebuild: shipped PE + recovered table")
    rebuilt = OfflineImage(image, table)
    stats = rebuilt.stats()
    print(f"ledger: {stats.recovered_verified} verified pages, "
          f"{stats.noaccess} noaccess -> {stats.encrypted_coverage:.1%} "
          f"of encrypted pages readable offline")
    matched, mismatched = rebuilt.matches_process(target)
    print(f"byte-exact vs the live process: {matched} matched, "
          f"{mismatched} mismatched")
    try:
        rebuilt.read(next(iter(OUTSIDE)) * PAGE, 4)
    except NoAccessException as exc:
        print(f"residual gap kept honest: {exc}")
    report["offline"] = {
        "verified": stats.recovered_verified, "noaccess": stats.noaccess,
        "coverage": round(stats.encrypted_coverage, 4),
        "matched_live": matched, "mismatched_live": mismatched,
    }

    # ------------------------------------------------------------------
    section("[7] protection churn: idle warm pages re-encrypt for real")
    churn_target = NativeTarget.launch(pe_path,
                                       nonce_hex=gamma.module_nonce.hex(),
                                       build_id=b"build-alpha",
                                       build_bound=True, image=image,
                                       cool_ms=400)
    churn_target.request_warm(3)
    before = churn_target.page_state(3 * PAGE)
    time.sleep(1.2)
    after = churn_target.page_state(3 * PAGE)
    _, churn_err = churn_target.raw_read(3 * PAGE, 16)
    churn_stats = churn_target.stats()
    print(f"page 3 after warm: {before}; 1.2 s idle with --cool-ms 400: "
          f"{after}; raw read -> winerror {churn_err}")
    print(f"churn events emitted by the target: "
          f"{churn_stats['churn_events']} (observable from outside via "
          "VirtualQueryEx — the detection side of the same coin)")
    report["churn"] = {"before": before, "after": after,
                       "winerror": churn_err,
                       "events": churn_stats["churn_events"]}
    churn_target.close()

    # ------------------------------------------------------------------
    section("[8] cross-build classification of the recovered table")
    raw_v2 = synth_module(n_pages, b"native-demo/v2")
    gamma_v2 = GammaSource(b"native-demo-nonce", b"build-beta",
                           build_bound=True)
    pe_v2, image_v2 = build_pe(workdir, raw_v2, gamma_v2,
                               name="target-beta.exe")
    t_v2 = NativeTarget.launch(pe_v2, nonce_hex=gamma_v2.module_nonce.hex(),
                               build_id=b"build-beta", build_bound=True,
                               image=image_v2)
    t_v2.set_phase("run")
    res_bound = crossbuild_test(image, table, image_v2, provider(t_v2))
    print(f"build-bound rebuild : {res_bound}")
    t_v2.close()
    report["crossbuild"] = {"build_bound": res_bound.verdict,
                            "match_ratio": round(res_bound.match_ratio, 4)}

    with tempfile.TemporaryDirectory() as tmp:
        table.save(Path(tmp), source_file_digest=image.file_digest())
        try:
            GammaTable.load(Path(tmp),
                            expect_file_digest=image_v2.file_digest())
        except IntegrityError:
            print("sha-gate            : refuses the old table for a new file "
                  "(fail-closed)")

    # position-bound family: the stream keys on the page offset only
    gamma_pos = GammaSource(b"native-demo-nonce")
    pe_pos_old, image_pos_old = build_pe(workdir, raw, gamma_pos,
                                         name="target-pos1.exe")
    pe_pos_new, image_pos_new = build_pe(workdir, raw_v2, gamma_pos,
                                         name="target-pos2.exe")
    t_pos = NativeTarget.launch(pe_pos_new, nonce_hex=gamma_pos.module_nonce.hex(),
                                image=image_pos_new)
    t_pos.set_phase("run")
    pos_table = GammaTable()
    t_pos_old = NativeTarget.launch(pe_pos_old,
                                    nonce_hex=gamma_pos.module_nonce.hex(),
                                    image=image_pos_old)
    harvest(t_pos_old, image_pos_old, pos_table)
    res_pos = crossbuild_test(image_pos_old, pos_table, image_pos_new,
                              provider(t_pos))
    print(f"position-bound      : {res_pos}")
    t_pos.close()
    t_pos_old.close()
    report["crossbuild"]["position_bound"] = res_pos.verdict

    # mixed rotation: the new build kept the old stream for some pages
    override = {p: gamma.gamma(p, PAGE) for p in range(MIXED_OLD_PAGES)
                if p not in DATA_PAGES}
    pe_mixed, image_mixed = build_pe(workdir, raw_v2, gamma_v2,
                                     name="target-mixed.exe",
                                     gamma_override=override)
    t_mixed = NativeTarget.launch(
        pe_mixed, nonce_hex=gamma_v2.module_nonce.hex(),
        build_id=b"build-beta", build_bound=True, image=image_mixed,
        alt_nonce_hex=gamma.module_nonce.hex(), alt_build_id=b"build-alpha",
        alt_pages=f"0-{MIXED_OLD_PAGES - 1}")
    t_mixed.set_phase("run")
    res_mixed = crossbuild_test(image, table, image_mixed, provider(t_mixed))
    print(f"mixed rotation      : {res_mixed}")
    t_mixed.close()
    report["crossbuild"]["mixed"] = res_mixed.verdict

    # ------------------------------------------------------------------
    section("[9] summary")
    total_faults = int(target.stats()["faults"]) + tail.recovered
    print(f"* real access violations handled by the target's own VEH: "
          f"{total_faults} on the primary target alone")
    print(f"* protection reduced to an offline XOR cipher for "
          f"{stats.encrypted_coverage:.1%} of encrypted pages, "
          "with zero key material extracted")
    print(f"* every plaintext byte came from ReadProcessMemory on a page "
          "the target itself decrypted")
    print(f"* rebuild handling is classification, not guesswork: "
          f"{res_bound.verdict} / {res_pos.verdict} / {res_mixed.verdict}, "
          "behind a sha-gate")
    print(f"* measured, not asserted: {stats_line(latencies)} per warm")

    target.close()

    args.out.mkdir(parents=True, exist_ok=True)
    report_path = args.out / "native_report.json"
    report_path.write_text(json.dumps(report, indent=2, default=str))
    print(f"\nreport written: {report_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
