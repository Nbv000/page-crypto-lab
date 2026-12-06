"""Static triage of a shipped PE: headers, sections, page entropy.

Usage:  python tools/inspect_pe.py <file.exe>

This is phase 0 of the methodology made concrete: map the file before
touching a process.  A page-granular scheme shows up as uniformly high
entropy, page-aligned, with sharp boundaries at section edges — as
opposed to compressed or plain data regions.
"""

from __future__ import annotations

import argparse
import statistics
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from native.entropy import page_entropies
from native.pe import parse

PROTECTION_NAMES = {0x60000020: "CODE|EXECUTE|READ",
                    0x40000040: "INITIALIZED_DATA|READ"}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("path", type=Path)
    args = parser.parse_args()

    pe = parse(args.path)
    print(f"file        : {pe.path}")
    print(f"machine     : {pe.machine:#x} (AMD64)")
    print(f"entry rva   : {pe.entry_rva:#x}")
    print(f"image base  : {pe.image_base:#x}")
    print(f"sections    :")
    for s in pe.sections:
        flags = PROTECTION_NAMES.get(s.characteristics,
                                     f"{s.characteristics:#x}")
        print(f"  {s.name:<8} va {s.virtual_address:#8x} "
              f"vsize {s.virtual_size:#8x} raw {s.raw_size:#8x}  {flags}")

    text = pe.section(".text").data
    layout = pe.layout()
    entropies = page_entropies(text[: layout["n_pages"] * layout["page_size"]])
    data_pages = set(layout.get("data_pages", []))
    encrypted = [e for i, e in enumerate(entropies) if i not in data_pages]
    plain = [e for i, e in enumerate(entropies) if i in data_pages]
    print(f"page size   : {layout['page_size']:#x}  "
          f"pages: {layout['n_pages']} "
          f"(data: {sorted(data_pages)})")
    if encrypted:
        print(f"entropy     : encrypted pages median "
              f"{statistics.median(encrypted):.2f} bits/byte "
              f"(min {min(encrypted):.2f}), data pages "
              + (f"median {statistics.median(plain):.2f}" if plain else "n/a"))
    high = sum(1 for e in encrypted if e > 7.5)
    print(f"triage      : {high}/{len(encrypted)} encrypted pages above "
          f"7.5 bits/byte -> page-granular crypto, not compression")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
