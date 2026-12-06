"""PE container format tests — portable, no Windows APIs touched."""

import struct
import tempfile
import unittest
from pathlib import Path

from native import pe
from native.entropy import page_entropies, shannon
from veil.keystream import GammaSource
from veil.packer import PAGE, PageKind, pack
from veil.synth import synth_module


def build(page_count=8, *, data=(), state=(), outside=(), seed=b"pe-seed"):
    raw = synth_module(page_count, seed)
    gamma = GammaSource(b"pe-nonce", b"build-pe", build_bound=True)
    packed = pack(raw, gamma, data_pages=data, state_pages=state)
    out = tempfile.mkdtemp(prefix="pcl_pe_")
    path = pe.emit(Path(out) / "t.exe", packed, data_pages=set(data),
                   state_pages=set(state), outside_pages=set(outside))
    return raw, packed, path


class TestPEFormat(unittest.TestCase):
    def test_signatures_and_headers(self):
        _, _, path = build()
        blob = path.read_bytes()
        self.assertEqual(blob[:2], b"MZ")
        e = struct.unpack_from("<I", blob, 0x3C)[0]
        self.assertEqual(blob[e:e + 4], b"PE\x00\x00")
        machine, nsec, *_ = struct.unpack_from("<HHIIIHH", blob, e + 4)
        self.assertEqual(machine, 0x8664)
        self.assertEqual(nsec, 2)

    def test_parse_roundtrip(self):
        raw, packed, path = build(8, data={5}, state={6})
        parsed = pe.parse(path)
        self.assertEqual(parsed.machine, 0x8664)
        self.assertEqual(parsed.entry_rva, 0x1000)
        text = parsed.section(".text")
        self.assertEqual(text.data, packed.cipher_blob())
        layout = parsed.layout()
        self.assertEqual(layout["n_pages"], 8)
        self.assertEqual(layout["page_size"], PAGE)
        self.assertEqual(layout["data_pages"], [5])
        self.assertEqual(layout["state_pages"], [6])

    def test_image_view_and_digest(self):
        _, packed, path = build(8, data={5}, state={6}, outside={4})
        image = pe.pe_image(path)
        self.assertEqual(image.file_digest(),
                         __import__("hashlib").sha256(path.read_bytes()).hexdigest())
        self.assertIs(image.pages[5].kind, PageKind.DATA)
        self.assertIs(image.pages[6].kind, PageKind.STATE)
        self.assertIs(image.pages[0].kind, PageKind.CODE)
        self.assertEqual(image.cipher_blob(), packed.cipher_blob())

    def test_entry_inside_text(self):
        _, _, path = build()
        parsed = pe.parse(path)
        text = parsed.section(".text")
        self.assertLessEqual(text.virtual_address, parsed.entry_rva)
        self.assertLess(parsed.entry_rva,
                        text.virtual_address + text.virtual_size)

    def test_alignment(self):
        _, packed, path = build(8)
        parsed = pe.parse(path)
        raw_len = path.stat().st_size
        self.assertEqual(raw_len % 0x200, 0)
        for section in parsed.sections:
            self.assertEqual(section.virtual_address % 0x1000, 0)
            self.assertEqual(section.raw_pointer % 0x200, 0)

    def test_entropy_contrast(self):
        raw, packed, _ = build(8, data={7})
        entropies = page_entropies(packed.cipher_blob())
        self.assertGreater(min(e for i, e in enumerate(entropies) if i != 7), 7.0)
        # page 7 is DATA: shipped plain, so it keeps its synthetic entropy
        self.assertLess(entropies[7], 8.0)

    def test_entropy_of_constant_is_zero(self):
        self.assertEqual(shannon(b"\x00" * 4096), 0.0)
        self.assertEqual(shannon(b""), 0.0)

    def test_rejects_bad_magic(self):
        path = Path(tempfile.mkdtemp()) / "bad.exe"
        path.write_bytes(b"ZM" + b"\x00" * 600)
        with self.assertRaises(ValueError):
            pe.parse(path)


if __name__ == "__main__":
    unittest.main()