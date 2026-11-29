import unittest

from bypass.offline_image import NoAccessException, OfflineImage
from bypass.recover import GammaTable, assume_plain_zero, harvest
from veil.keystream import GammaSource
from veil.packer import PAGE, pack
from veil.process import ProtectedProcess
from veil.synth import synth_module


def make_image_world(page_count=8, outside=()):
    raw = synth_module(page_count, b"image-seed")
    gamma = GammaSource(b"nonce", b"build-1", build_bound=True)
    packed = pack(raw, gamma, data_pages={0}, state_pages={page_count - 1})
    proc = ProtectedProcess(packed, gamma, outside_decryptor=outside)
    proc.set_phase(ProtectedProcess.RUN)
    table = GammaTable()
    harvest(proc, packed, table)
    return raw, packed, proc, table


class TestOfflineImage(unittest.TestCase):
    def test_reads_recovered_and_plain_pages(self):
        raw, packed, proc, table = make_image_world()
        image = OfflineImage(packed, table)
        self.assertEqual(image.read(2 * PAGE + 5, 20), raw[2 * PAGE + 5 : 2 * PAGE + 25])
        self.assertEqual(image.read(10, 16), raw[10:26])  # plain data page

    def test_noaccess_gap_raises(self):
        raw, packed, proc, table = make_image_world(outside={2})
        image = OfflineImage(packed, table)
        with self.assertRaises(NoAccessException):
            image.read(2 * PAGE, 4)
        self.assertIsNone(image.page_flag(2))

    def test_stats_and_coverage(self):
        raw, packed, proc, table = make_image_world(outside={2})
        stats = OfflineImage(packed, table).stats()
        self.assertEqual(stats.total_pages, 8)
        self.assertEqual(stats.encrypted_pages, 7)
        self.assertEqual(stats.recovered_verified, 6)
        self.assertEqual(stats.noaccess, 1)
        self.assertAlmostEqual(stats.encrypted_coverage, 6 / 7)

    def test_matches_live_process_byte_exact(self):
        raw, packed, proc, table = make_image_world()
        image = OfflineImage(packed, table)
        matched, mismatched = image.matches_process(proc)
        self.assertEqual((matched, mismatched), (7, 0))

    def test_assumed_entries_flagged_not_mixed(self):
        raw = synth_module(4, b"flag-seed")
        gamma = GammaSource(b"nonce", b"build-1", build_bound=True)
        packed = pack(raw, gamma, data_pages={0})
        proc = ProtectedProcess(packed, gamma)
        table = GammaTable()
        harvest(proc, packed, table, pages=[2])
        added = assume_plain_zero(packed, table, pages=[1, 2])
        self.assertEqual(added, 1)  # page 2 is already verified; only 1 assumed
        image = OfflineImage(packed, table)
        self.assertEqual(image.page_flag(1), "assumed")
        self.assertEqual(image.page_flag(2), "verified")
        self.assertIsNone(image.page_flag(3))


if __name__ == "__main__":
    unittest.main()
