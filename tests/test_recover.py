import tempfile
import unittest
from pathlib import Path

from bypass.recover import (
    GammaTable,
    IntegrityError,
    assume_plain_zero,
    harvest,
    recover_gamma,
    verify_against_process,
)
from veil.keystream import GammaSource
from veil.packer import pack
from veil.process import ProtectedProcess
from veil.synth import synth_module


def make_world(page_count=8, build=b"build-1", phase=ProtectedProcess.BOOT, outside=()):
    raw = synth_module(page_count, b"world-seed")
    gamma = GammaSource(b"nonce", build, build_bound=True)
    packed = pack(raw, gamma, data_pages={0}, state_pages={page_count - 1})
    proc = ProtectedProcess(packed, gamma, phase=phase, outside_decryptor=outside)
    return proc, packed


class TestKnownPlaintext(unittest.TestCase):
    def test_recover_gamma_is_xor(self):
        cipher = bytes(range(32))
        plain = bytes((b ^ 0x5A) for b in range(32))
        gamma = recover_gamma(cipher, plain)
        self.assertEqual(bytes(c ^ g for c, g in zip(cipher, gamma)), plain)

    def test_length_mismatch_rejected(self):
        with self.assertRaises(ValueError):
            recover_gamma(b"\x00", b"\x00\x00")


class TestHarvest(unittest.TestCase):
    def test_full_harvest_with_state_pitfall(self):
        proc, packed = make_world(page_count=8)
        table = GammaTable()
        boot = harvest(proc, packed, table)
        self.assertEqual(boot.attempted, 7)   # 7 encrypted pages
        self.assertEqual(boot.zero_mapped, 1)  # state page reads as zeros at boot
        self.assertEqual(boot.recovered, 6)
        proc.set_phase(ProtectedProcess.RUN)
        tail = harvest(proc, packed, table, pages=[7])
        self.assertEqual(tail.recovered, 1)
        self.assertEqual(len(table), 7)

    def test_unrecoverable_page_reported_not_recovered(self):
        proc, packed = make_world(page_count=6, outside={3})
        table = GammaTable()
        rep = harvest(proc, packed, table)
        self.assertEqual(rep.unrecoverable, 1)
        self.assertIsNone(table.gamma_for(3))

    def test_verify_against_independent_process(self):
        proc, packed = make_world()
        proc.set_phase(ProtectedProcess.RUN)
        table = GammaTable()
        harvest(proc, packed, table)
        fresh, packed2 = make_world()
        fresh.set_phase(ProtectedProcess.RUN)
        rep = verify_against_process(fresh, packed2, table)
        self.assertEqual((rep.matched, rep.mismatched, rep.skipped), (7, 0, 0))

    def test_verify_detects_foreign_build(self):
        proc, packed = make_world(build=b"build-1")
        proc.set_phase(ProtectedProcess.RUN)
        table = GammaTable()
        harvest(proc, packed, table)
        other_proc, other_packed = make_world(build=b"build-2")
        other_proc.set_phase(ProtectedProcess.RUN)
        rep = verify_against_process(other_proc, other_packed, table)
        self.assertEqual(rep.matched, 0)
        self.assertEqual(rep.mismatched, 7)


class TestTablePersistence(unittest.TestCase):
    def test_roundtrip_and_sha_gates(self):
        proc, packed = make_world(page_count=4)
        proc.set_phase(ProtectedProcess.RUN)
        table = GammaTable()
        harvest(proc, packed, table)
        digest = packed.file_digest()
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            table.save(tmp, source_file_digest=digest)
            loaded = GammaTable.load(tmp, expect_file_digest=digest)
            self.assertEqual(loaded.pages(), table.pages())
            for page in table.pages():
                self.assertEqual(loaded.gamma_for(page), table.gamma_for(page))
            # sha-gate: refuse the table for a different file
            with self.assertRaises(IntegrityError):
                GammaTable.load(tmp, expect_file_digest="0" * 64)
            # integrity gate: refuse a tampered table.bin
            blob = bytearray((tmp / "table.bin").read_bytes())
            blob[10] ^= 0xFF
            (tmp / "table.bin").write_bytes(bytes(blob))
            with self.assertRaises(IntegrityError):
                GammaTable.load(tmp, expect_file_digest=digest)


if __name__ == "__main__":
    unittest.main()
