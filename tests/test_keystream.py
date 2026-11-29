import unittest

from veil.keystream import GammaSource


class TestGammaSource(unittest.TestCase):
    def test_deterministic(self):
        src = GammaSource(b"nonce")
        self.assertEqual(src.gamma(3, 100), src.gamma(3, 100))

    def test_prefix_property(self):
        src = GammaSource(b"nonce")
        self.assertEqual(src.gamma(7, 16), src.gamma(7, 64)[:16])

    def test_differs_across_pages(self):
        src = GammaSource(b"nonce")
        self.assertNotEqual(src.gamma(0, 64), src.gamma(1, 64))

    def test_build_bound_requires_build_id(self):
        with self.assertRaises(ValueError):
            GammaSource(b"nonce", build_bound=True)

    def test_build_rotation(self):
        position = GammaSource(b"nonce")
        self.assertEqual(
            position.gamma(5, 64), GammaSource(b"nonce").gamma(5, 64)
        )
        build_a = GammaSource(b"nonce", b"build-a", build_bound=True)
        build_b = GammaSource(b"nonce", b"build-b", build_bound=True)
        self.assertNotEqual(build_a.gamma(5, 64), build_b.gamma(5, 64))


if __name__ == "__main__":
    unittest.main()
