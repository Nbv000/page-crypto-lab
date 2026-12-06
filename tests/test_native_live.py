"""Live end-to-end test of the native layer (Windows 64-bit only).

Spawns real child processes; every spawned host is terminated in a
``finally``, and the whole module is skipped where the native layer
cannot exist (non-Windows, 32-bit Python).
"""

import ctypes
import sys
import tempfile
import time
import unittest
from pathlib import Path

from veil.keystream import GammaSource
from veil.packer import PAGE, pack
from veil.process import UnrecoverableFault
from veil.synth import synth_module

NATIVE = sys.platform == "win32" and ctypes.sizeof(ctypes.c_void_p) == 8

if NATIVE:
    from bypass.recover import GammaTable, harvest, verify_against_process
    from native import pe
    from native.analyst import NativeTarget

N = 8
DATA = {5}
STATE = {6, 7}
OUTSIDE = {4}


def make_image(directory: Path, *, seed=b"live/v1", build_id=b"build-live",
               nonce=b"live-nonce", override=None):
    raw = synth_module(N, seed)
    gamma = GammaSource(nonce, build_id, build_bound=True)
    packed = pack(raw, gamma, data_pages=DATA, state_pages=STATE,
                  gamma_override=override)
    path = pe.emit(directory / "target.exe", packed, data_pages=DATA,
                   state_pages=STATE, outside_pages=OUTSIDE)
    return raw, gamma, path, pe.pe_image(path)


@unittest.skipUnless(NATIVE, "native layer needs Windows 64-bit")
class TestNativeLive(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="pcl_live_"))
        self.raw, self.gamma, self.path, self.image = make_image(self.dir)
        self.targets = []

    def tearDown(self):
        for target in self.targets:
            try:
                target.close()
            except Exception:
                pass

    def launch(self, **kwargs):
        target = NativeTarget.launch(
            self.path, nonce_hex=self.gamma.module_nonce.hex(),
            build_id=b"build-live", build_bound=True, image=self.image,
            **kwargs,
        )
        self.targets.append(target)
        return target

    # -- the mechanics ---------------------------------------------------

    def test_cold_page_is_noaccess_and_unreadable_raw(self):
        target = self.launch()
        self.assertEqual(target.page_state(0), "cold")
        data, err = target.raw_read(0, 16)
        self.assertIsNone(data)
        self.assertEqual(err, 299)  # ERROR_PARTIAL_COPY

    def test_warm_is_a_real_access_violation(self):
        target = self.launch()
        target.request_warm(0)
        self.assertEqual(target.page_state(0), "warm")
        acks = [e for e in target.events if e.get("cmd") == "warm"]
        self.assertEqual(acks[-1]["code"], "0xC0000005")
        self.assertGreater(acks[-1]["dur_us"], 0)

    def test_read_returns_exact_plaintext(self):
        target = self.launch()
        self.assertEqual(target.read(0, PAGE), self.raw[:PAGE])
        self.assertEqual(target.fault_count, 1)

    def test_outside_domain_is_unrecoverable(self):
        target = self.launch()
        with self.assertRaises(UnrecoverableFault):
            target.request_warm(next(iter(OUTSIDE)))

    def test_state_pages_zero_at_boot_real_at_run(self):
        target = self.launch()
        page = next(iter(STATE))
        self.assertEqual(target.page_state(page * PAGE), "zero-mapped")
        self.assertEqual(target.read(page * PAGE, 8), b"\x00" * 8)
        target.set_phase("run")
        self.assertEqual(target.read(page * PAGE, PAGE),
                         self.raw[page * PAGE:(page + 1) * PAGE])

    def test_cooling_reencrypts_page(self):
        target = self.launch(cool_ms=300)
        target.request_warm(2)
        self.assertEqual(target.page_state(2 * PAGE), "warm")
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if target.page_state(2 * PAGE) == "cold":
                break
            time.sleep(0.05)
        self.assertEqual(target.page_state(2 * PAGE), "cold")
        data, err = target.raw_read(2 * PAGE, 8)
        self.assertIsNone(data)
        self.assertEqual(err, 299)
        self.assertGreaterEqual(int(target.stats()["churn_events"]), 1)

    def test_handle_reopen_path(self):
        target = self.launch()
        target.request_warm(0)
        target.drop_handle()
        self.assertEqual(target.read(0, 16), self.raw[:16])

    # -- the pipeline over the live target ---------------------------------

    def test_harvest_and_cross_process_verify(self):
        target = self.launch()
        table = GammaTable()
        report = harvest(target, self.image, table)
        self.assertEqual(report.recovered, N - len(DATA) - len(OUTSIDE)
                         - len(STATE))
        self.assertEqual(report.unrecoverable, len(OUTSIDE))
        self.assertEqual(report.zero_mapped, len(STATE))

        other = self.launch(phase="run")
        cross = verify_against_process(other, self.image, table)
        self.assertEqual(cross.matched, len(table))
        self.assertEqual(cross.mismatched, 0)

    def test_partial_rotation_classifies_as_partial(self):
        target = self.launch()
        table = GammaTable()
        harvest(target, self.image, table)

        gamma_v2 = GammaSource(b"live-nonce", b"build-v2", build_bound=True)
        raw_v2 = synth_module(N, b"live/v2")
        override = {p: self.gamma.gamma(p, PAGE) for p in range(3)
                    if p not in DATA}
        packed_v2 = pack(raw_v2, gamma_v2, data_pages=DATA,
                         state_pages=STATE, gamma_override=override)
        path_v2 = pe.emit(self.dir / "target_v2.exe", packed_v2,
                          data_pages=DATA, state_pages=STATE,
                          outside_pages=OUTSIDE)
        image_v2 = pe.pe_image(path_v2)
        alt = NativeTarget.launch(
            path_v2, nonce_hex=gamma_v2.module_nonce.hex(),
            build_id=b"build-v2", build_bound=True, image=image_v2,
            alt_nonce_hex=self.gamma.module_nonce.hex(),
            alt_build_id=b"build-live", alt_pages="0-2",
        )
        self.targets.append(alt)
        alt.set_phase("run")
        from bypass.crossbuild import crossbuild_test

        def provider(page):
            try:
                return alt.read(page * PAGE, PAGE)
            except UnrecoverableFault:
                return None

        result = crossbuild_test(self.image, table, image_v2, provider)
        self.assertEqual(result.verdict, "partial")


if __name__ == "__main__":
    unittest.main()