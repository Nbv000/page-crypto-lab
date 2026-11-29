import unittest

from veil.keystream import GammaSource
from veil.packer import PAGE, pack
from veil.process import ProtectedProcess, UnrecoverableFault
from veil.synth import synth_module


def build(page_count: int = 6, **pack_kw):
    raw = synth_module(page_count, b"proc-seed")
    gamma = GammaSource(b"nonce", b"build-1", build_bound=True)
    packed = pack(raw, gamma, **pack_kw)
    return raw, gamma, packed


class TestProtectedProcess(unittest.TestCase):
    def test_cold_read_faults_then_decrypts(self):
        raw, gamma, packed = build(4)
        proc = ProtectedProcess(packed, gamma)
        self.assertEqual(proc.read(0, 16), raw[:16])
        self.assertEqual(proc.fault_count, 1)
        self.assertIn(0, proc.warm_pages)
        self.assertEqual(proc.page_state(0), "warm")

    def test_reread_does_not_refault(self):
        raw, gamma, packed = build(4)
        proc = ProtectedProcess(packed, gamma)
        proc.read(0, 16)
        proc.read(0, 16)
        self.assertEqual(proc.fault_count, 1)

    def test_read_spans_two_cold_pages(self):
        raw, gamma, packed = build(4)
        proc = ProtectedProcess(packed, gamma)
        rva = PAGE - 8
        self.assertEqual(proc.read(rva, 16), raw[rva : rva + 16])
        self.assertEqual(proc.fault_count, 2)

    def test_data_pages_read_without_fault(self):
        raw, gamma, packed = build(4, data_pages={1})
        proc = ProtectedProcess(packed, gamma)
        self.assertEqual(proc.page_state(PAGE), "data")
        self.assertEqual(proc.read(PAGE, 8), raw[PAGE : PAGE + 8])
        self.assertEqual(proc.fault_count, 0)

    def test_page_outside_decryptor_domain(self):
        raw, gamma, packed = build(4)
        proc = ProtectedProcess(packed, gamma, outside_decryptor={1})
        with self.assertRaises(UnrecoverableFault):
            proc.read(PAGE, 4)
        # the fault was real and delivered before the handler refused it
        self.assertEqual(proc.fault_count, 1)

    def test_state_pages_zero_mapped_at_boot(self):
        raw, gamma, packed = build(4, state_pages={3})
        proc = ProtectedProcess(packed, gamma)
        self.assertEqual(proc.page_state(3 * PAGE), "zero-mapped")
        self.assertEqual(proc.read(3 * PAGE, 8), b"\x00" * 8)
        self.assertEqual(proc.fault_count, 0)

    def test_state_pages_real_in_run_phase(self):
        raw, gamma, packed = build(4, state_pages={3})
        proc = ProtectedProcess(packed, gamma)
        proc.set_phase(ProtectedProcess.RUN)
        self.assertEqual(proc.page_state(3 * PAGE), "cold")
        self.assertEqual(proc.read(3 * PAGE, 8), raw[3 * PAGE : 3 * PAGE + 8])
        self.assertEqual(proc.fault_count, 1)
        # back at boot the zero mapping returns
        proc.set_phase(ProtectedProcess.BOOT)
        self.assertEqual(proc.read(3 * PAGE, 8), b"\x00" * 8)

    def test_cooling_reencrypts_idle_pages(self):
        raw, gamma, packed = build(4)
        proc = ProtectedProcess(packed, gamma, cool_after=2)
        proc.read(0, 4)
        self.assertEqual(proc.page_state(0), "warm")
        proc.read(2 * PAGE, 4)
        proc.read(2 * PAGE, 4)
        proc.read(2 * PAGE, 4)
        self.assertEqual(proc.page_state(0), "cold")
        proc.read(0, 4)
        # page 0 faulted, warmed, cooled, and faulted again on its own
        page0_faults = [entry for entry in proc.fault_log if entry[1] == 0]
        self.assertEqual(len(page0_faults), 2)


if __name__ == "__main__":
    unittest.main()
