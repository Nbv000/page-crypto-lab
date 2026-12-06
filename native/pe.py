"""A real PE32+ file as the lab's "shipped binary" (portable, stdlib only).

The emitter writes a structurally valid x64 PE image whose ``.text``
section carries the encrypted pages and whose ``.rdata`` carries a
layout table (page size, page count, page roles).  The file is a
*container*: it is never executed — the native host maps its sections
and runs the protection mechanics around them (``native/host.py``).
Valid headers still matter: external PE tooling parses the file, and
the analyst's cipher pages come from the file on disk, exactly like a
real protected binary.

Everything is deterministic (zeroed timestamp, fixed layout), so the
same inputs always produce the same file digest — the identity the
keystream-table sha-gate keys on.
"""

from __future__ import annotations

import hashlib
import json
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import List

from veil.packer import PAGE, PackedImage, Page, PageKind

LAYOUT_MAGIC = b"PCL1"
LAYOUT_FORMAT = "pcl-layout/v1"

MACHINE_AMD64 = 0x8664
FILE_ALIGNMENT = 0x200
SECTION_ALIGNMENT = 0x1000

_HDR_DOS_STUB = (
    b"This program cannot be run in DOS mode.\r\r\n$"
)
_ENTRY_RVA = 0x1000  # entry points into the encrypted region, packer-style
_IMAGE_BASE = 0x140000000


def _align(value: int, alignment: int) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


@dataclass
class PESection:
    name: str
    virtual_address: int
    virtual_size: int
    raw_pointer: int
    raw_size: int
    characteristics: int
    data: bytes = field(repr=False, default=b"")


@dataclass
class PEFile:
    path: Path
    machine: int
    entry_rva: int
    image_base: int
    sections: List[PESection]

    def section(self, name: str) -> PESection:
        for section in self.sections:
            if section.name == name:
                return section
        raise KeyError(f"no section {name!r}")

    def layout(self) -> dict:
        """The embedded page-layout table from ``.rdata``."""
        blob = self.section(".rdata").data
        if not blob.startswith(LAYOUT_MAGIC):
            raise ValueError("rdata does not carry a page-crypto layout")
        table = json.loads(blob[len(LAYOUT_MAGIC):].decode("utf-8"))
        if table.get("format") != LAYOUT_FORMAT:
            raise ValueError(f"unknown layout format {table.get('format')!r}")
        return table

    def text_pages(self) -> bytes:
        """The raw ``.text`` payload, trimmed to whole pages."""
        section = self.section(".text")
        layout = self.layout()
        n = layout["n_pages"] * layout["page_size"]
        payload = section.data[:n]
        if len(payload) != n:
            raise ValueError(f".text holds {len(payload)} bytes, layout wants {n}")
        return payload


class PEImage(PackedImage):
    """A :class:`PackedImage` recovered from a PE file on disk.

    The analyst-side view: cipher pages from ``.text``, page roles from
    the layout table, and the *file's own* sha256 as the build identity —
    which is exactly what the table sha-gate must key on.
    """

    def __init__(self, pe: PEFile) -> None:
        layout = pe.layout()
        if layout["page_size"] != PAGE:
            raise ValueError(f"layout page size {layout['page_size']} != {PAGE:#x}")
        blob = pe.text_pages()
        data_set = set(layout.get("data_pages", []))
        state_set = set(layout.get("state_pages", []))
        pages: List[Page] = []
        for index in range(layout["n_pages"]):
            cipher = blob[index * PAGE : (index + 1) * PAGE]
            if index in data_set:
                kind, plain = PageKind.DATA, cipher  # data ships in the clear
            elif index in state_set:
                kind, plain = PageKind.STATE, b""
            else:
                kind, plain = PageKind.CODE, b""
            pages.append(Page(index=index, rva=index * PAGE, kind=kind,
                              plain=plain, cipher=cipher))
        super().__init__(pages=pages, module_nonce=b"")
        self.path = pe.path

    def file_digest(self) -> str:
        """The sha256 of the PE file itself — the build identity."""
        return hashlib.sha256(self.path.read_bytes()).hexdigest()


def emit(path: Path, packed: PackedImage, *,
         data_pages: set, state_pages: set, outside_pages: set) -> Path:
    """Write the "shipped binary": ``packed`` cipher pages inside a PE.

    ``data_pages`` / ``state_pages`` / ``outside_pages`` mirror what the
    vendor runtime knows about its own module; they are embedded in
    ``.rdata`` so both the host and the analyst can map page roles
    without any side channel.  No key material is written: the
    keystream derivation inputs stay with the runtime that launches
    (``native.host``), not with the artifact.
    """
    path = Path(path)
    blob = packed.cipher_blob()
    n_pages = len(packed.pages)
    if len(blob) != n_pages * PAGE:
        raise ValueError("cipher blob is not page-aligned")

    layout = {
        "format": LAYOUT_FORMAT,
        "page_size": PAGE,
        "n_pages": n_pages,
        "data_pages": sorted(data_pages),
        "state_pages": sorted(state_pages),
        "outside_pages": sorted(outside_pages),
    }
    rdata = LAYOUT_MAGIC + json.dumps(layout, indent=1).encode("utf-8")

    text_raw_size = _align(len(blob), FILE_ALIGNMENT)
    rdata_raw_size = _align(len(rdata), FILE_ALIGNMENT)
    text_va = _ENTRY_RVA
    rdata_va = text_va + _align(n_pages * PAGE, SECTION_ALIGNMENT)
    size_of_image = rdata_va + _align(len(rdata), SECTION_ALIGNMENT)

    dos_header = bytearray(0x40)
    dos_header[0:2] = b"MZ"
    struct.pack_into("<I", dos_header, 0x3C, 0x80)

    stub = _HDR_DOS_STUB.ljust(0x40, b"\x00")

    file_header = struct.pack(
        "<HHIIIHH",
        MACHINE_AMD64,        # Machine: AMD64
        2,                    # NumberOfSections
        0,                    # TimeDateStamp: deterministic
        0, 0,                 # symbol table
        0xF0,                 # SizeOfOptionalHeader (PE32+ with 16 dirs)
        0x0022,               # EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE
    )

    # PE32+ optional header, built field by field (no fragile format string).
    optional = b"".join([
        struct.pack("<H", 0x20B),            # Magic: PE32+
        struct.pack("<BB", 14, 0),           # linker version
        struct.pack("<I", text_raw_size),    # SizeOfCode
        struct.pack("<I", rdata_raw_size),   # SizeOfInitializedData
        struct.pack("<I", 0),                # SizeOfUninitializedData
        struct.pack("<I", _ENTRY_RVA),       # AddressOfEntryPoint
        struct.pack("<I", text_va),          # BaseOfCode
        struct.pack("<Q", _IMAGE_BASE),      # ImageBase
        struct.pack("<I", SECTION_ALIGNMENT),
        struct.pack("<I", FILE_ALIGNMENT),
        struct.pack("<HHHH", 6, 0, 0, 0),    # OS version, image version
        struct.pack("<HH", 6, 0),            # subsystem version
        struct.pack("<I", 0),                # Win32VersionValue
        struct.pack("<I", size_of_image),
        struct.pack("<I", FILE_ALIGNMENT),   # SizeOfHeaders
        struct.pack("<I", 0),                # CheckSum (not loaded by OS)
        struct.pack("<HH", 3, 0),            # Subsystem: CUI, DllChar
        struct.pack("<QQ", 0x100000, 0x1000),  # stack reserve/commit
        struct.pack("<QQ", 0x100000, 0x1000),  # heap reserve/commit
        struct.pack("<I", 0),                # LoaderFlags
        struct.pack("<I", 16),               # NumberOfRvaAndSizes
        b"\x00" * (16 * 8),                  # data directories, all empty
    ])

    def section_header(name: bytes, vsize: int, va: int, raw_size: int,
                       raw_ptr: int, chars: int) -> bytes:
        return struct.pack("<8sIIIIIIHHI", name, vsize, va, raw_size,
                           raw_ptr, 0, 0, 0, 0, chars)

    text_header = section_header(b".text", n_pages * PAGE, text_va,
                                 text_raw_size, FILE_ALIGNMENT, 0x60000020)
    rdata_header = section_header(b".rdata", len(rdata), rdata_va,
                                  rdata_raw_size, FILE_ALIGNMENT + text_raw_size,
                                  0x40000040)

    image = bytearray()
    image += dos_header + stub
    image += b"PE\x00\x00" + file_header + optional
    image += text_header + rdata_header
    image += b"\x00" * (FILE_ALIGNMENT - len(image))
    image += blob.ljust(text_raw_size, b"\x00")
    image += rdata.ljust(rdata_raw_size, b"\x00")
    path.write_bytes(bytes(image))
    return path


def parse(path: Path) -> PEFile:
    """Read the file back: headers, sections, raw payloads."""
    path = Path(path)
    blob = path.read_bytes()
    if len(blob) < 0x200 or blob[0:2] != b"MZ":
        raise ValueError("not a PE file (no MZ)")
    e_lfanew = struct.unpack_from("<I", blob, 0x3C)[0]
    if blob[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError("bad PE signature")
    (machine, n_sections, _ts, _sym_ptr, _n_syms, size_opt,
     _chars) = struct.unpack_from("<HHIIIHH", blob, e_lfanew + 4)
    if machine != MACHINE_AMD64:
        raise ValueError(f"machine {machine:#x} is not AMD64")
    opt_off = e_lfanew + 24
    magic = struct.unpack_from("<H", blob, opt_off)[0]
    if magic != 0x20B:
        raise ValueError(f"optional header magic {magic:#x} is not PE32+")
    entry_rva = struct.unpack_from("<I", blob, opt_off + 16)[0]
    image_base = struct.unpack_from("<Q", blob, opt_off + 24)[0]

    sections: List[PESection] = []
    table_off = opt_off + size_opt
    for i in range(n_sections):
        off = table_off + i * 40
        (raw_name, vsize, va, raw_size, raw_ptr, _rel, _ln,
         _nrel, _nln, chars) = struct.unpack_from("<8sIIIIIIHHI", blob, off)
        name = raw_name.rstrip(b"\x00").decode("ascii", "replace")
        data = blob[raw_ptr : raw_ptr + min(raw_size, vsize)]
        sections.append(PESection(name=name, virtual_address=va,
                                  virtual_size=vsize, raw_pointer=raw_ptr,
                                  raw_size=raw_size, characteristics=chars,
                                  data=data))
    return PEFile(path=path, machine=machine, entry_rva=entry_rva,
                  image_base=image_base, sections=sections)


def pe_image(path: Path) -> PEImage:
    """The analyst-side :class:`PackedImage` view of a shipped PE file."""
    return PEImage(parse(path))
