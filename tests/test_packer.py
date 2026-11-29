import unittest

from veil.keystream import GammaSource
from veil.packer import PAGE, PageKind, pack, unpack
from veil.synth import synth_module


class TestPack(unittest.TestCase):
    def test_rejects_unaligned_raw(self):
        with self.assertRaises(ValueError):
            pack(b"\x00" * 5, GammaSource(b"n"))

    def test_roundtrip(self):
        raw = synth_module(8, b"seed")
        src = GammaSource(b"nonce", b"build-1", build_bound=True)
        packed = pack(raw, src, data_pages={2}, state_pages={6, 7})
        self.assertEqual(unpack(packed, src), raw)

    def test_data_pages_left_plain(self):
        raw = synth_module(4, b"seed")
        packed = pack(raw, GammaSource(b"n"), data_pages={1})
        self.assertEqual(packed.pages[1].cipher, raw[PAGE : 2 * PAGE])
        self.assertIs(packed.pages[1].kind, PageKind.DATA)

    def test_code_cipher_differs_from_plain(self):
        raw = synth_module(2, b"seed")
        packed = pack(raw, GammaSource(b"n"))
        self.assertNotEqual(packed.pages[0].cipher, packed.pages[0].plain)
        self.assertIs(packed.pages[0].kind, PageKind.CODE)

    def test_file_digest_stable_and_discriminating(self):
        raw = synth_module(4, b"s")
        src = GammaSource(b"n")
        self.assertEqual(pack(raw, src).file_digest(), pack(raw, src).file_digest())
        self.assertNotEqual(
            pack(raw, src).file_digest(),
            pack(synth_module(4, b"t"), src).file_digest(),
        )

    def test_gamma_override_builds_partial_rotation(self):
        raw = synth_module(2, b"s")
        src = GammaSource(b"n")
        other = GammaSource(b"other")
        normal = pack(raw, src)
        mixed = pack(raw, src, gamma_override={0: other.gamma(0, PAGE)})
        self.assertNotEqual(mixed.pages[0].cipher, normal.pages[0].cipher)
        self.assertEqual(mixed.pages[1].cipher, normal.pages[1].cipher)


if __name__ == "__main__":
    unittest.main()
