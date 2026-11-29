import unittest

from bypass.crossbuild import (
    NOT_PORTABLE,
    PARTIAL,
    PORTABLE,
    SAME_BUILD,
    crossbuild_test,
)
from bypass.recover import GammaTable, harvest
from veil.keystream import GammaSource
from veil.packer import PAGE, pack
from veil.process import ProtectedProcess, UnrecoverableFault
from veil.synth import synth_module


def make(raw_seed: bytes, gamma: GammaSource, page_count: int = 8):
    raw = synth_module(page_count, raw_seed)
    packed = pack(raw, gamma, data_pages={0}, state_pages={page_count - 1})
    proc = ProtectedProcess(packed, gamma)
    proc.set_phase(ProtectedProcess.RUN)
    return packed, proc


def provider_from(proc):
    def plain(page):
        try:
            return proc.read(page * PAGE, PAGE)
        except UnrecoverableFault:
            return None

    return plain


def harvest_table(packed, proc):
    table = GammaTable()
    harvest(proc, packed, table)
    return table


class TestCrossBuild(unittest.TestCase):
    def test_same_build_short_circuits(self):
        gamma = GammaSource(b"nonce")
        packed, proc = make(b"same", gamma, 4)
        packed_again, _ = make(b"same", gamma, 4)
        table = harvest_table(packed, proc)
        res = crossbuild_test(packed, table, packed_again, provider_from(proc))
        self.assertEqual(res.verdict, SAME_BUILD)

    def test_position_bound_keystream_is_portable(self):
        gamma = GammaSource(b"nonce")  # position-bound family
        old_packed, old_proc = make(b"v1", gamma)
        new_packed, new_proc = make(b"v2", gamma)
        table = harvest_table(old_packed, old_proc)
        res = crossbuild_test(old_packed, table, new_packed, provider_from(new_proc))
        self.assertEqual(res.verdict, PORTABLE)
        self.assertEqual(res.pages_compared, 7)
        self.assertEqual(res.pages_matched, res.pages_compared)

    def test_build_bound_keystream_is_not_portable(self):
        old_packed, old_proc = make(b"v1", GammaSource(b"nonce", b"a", build_bound=True))
        new_packed, new_proc = make(b"v2", GammaSource(b"nonce", b"b", build_bound=True))
        table = harvest_table(old_packed, old_proc)
        res = crossbuild_test(old_packed, table, new_packed, provider_from(new_proc))
        self.assertEqual(res.verdict, NOT_PORTABLE)
        self.assertEqual(res.pages_matched, 0)

    def test_partial_rotation_is_partial(self):
        old_gamma = GammaSource(b"nonce", b"a", build_bound=True)
        new_gamma = GammaSource(b"nonce", b"b", build_bound=True)
        old_packed, old_proc = make(b"v1", old_gamma)
        table = harvest_table(old_packed, old_proc)
        raw_v2 = synth_module(8, b"v2")
        override = {p: old_gamma.gamma(p, PAGE) for p in range(1, 4)}
        mixed = pack(
            raw_v2, new_gamma, data_pages={0}, state_pages={7}, gamma_override=override
        )
        mixed_proc = ProtectedProcess(mixed, new_gamma)
        mixed_proc.set_phase(ProtectedProcess.RUN)
        res = crossbuild_test(old_packed, table, mixed, provider_from(mixed_proc))
        self.assertEqual(res.verdict, PARTIAL)
        self.assertEqual(res.pages_compared, 7)
        self.assertEqual(res.pages_matched, 3)

    def test_empty_table_rejected(self):
        gamma = GammaSource(b"nonce")
        old_packed, _ = make(b"v1", gamma)
        new_packed, _ = make(b"v2", gamma)
        with self.assertRaises(ValueError):
            crossbuild_test(old_packed, GammaTable(), new_packed, lambda page: None)


if __name__ == "__main__":
    unittest.main()
