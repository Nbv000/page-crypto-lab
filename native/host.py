"""The protected host process: real page protection, real faults.

Run as a child process::

    python -m native.host <pe-file> --nonce-hex <hex> --build-id <id> \
        [--build-bound] [--phase boot|run] [--cool-ms 0]

What it does:

1. parses the shipped PE, allocates a page-aligned region, and copies
   the cipher pages in (``VirtualAlloc`` + ``memcpy``);
2. flips every encrypted page to ``PAGE_NOACCESS``;
3. installs a real vectored exception handler through
   ``AddVectoredExceptionHandler`` — the handler is
   :meth:`ProtectedHost._on_access_violation`, decryption included;
4. serves a line protocol on stdin, printing JSON-line events on stdout.

The warm command is the whole point: the host performs a genuine
user-mode load from the target page (``msvcrt.memcpy`` through ctypes,
GIL released).  The CPU raises a real access violation, ntdll dispatches
it to our handler, the handler decrypts the page and flips protection,
and ``EXCEPTION_CONTINUE_EXECUTION`` resumes the memcpy.  Nothing is
fabricated: an outside reader gets ``ERROR_PARTIAL_COPY`` from
``ReadProcessMemory`` until the target itself has faulted the page.

The keystream derivation inputs are passed on the command line by the
launching "build system" and never written into the shipped file; the
file carries only cipher pages and page roles (``.rdata``).
"""

from __future__ import annotations

import argparse
import ctypes
import json
import sys
import threading
import time
from ctypes import byref, c_char_p, c_size_t, c_ulong, c_void_p
from pathlib import Path
from typing import Dict, List, Optional, Set

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from native import winapi
from native.pe import PAGE, parse
from native.veh import VehGuard
from veil.keystream import GammaSource
from veil.packer import PageKind

_COLD, _WARM, _ZERO = "cold", "warm", "zero"


def _xor(a: bytes, b: bytes) -> bytes:
    if len(a) != len(b):
        raise ValueError("length mismatch")
    return bytes(x ^ y for x, y in zip(a, b))


class ProtectedHost:
    """One protected module inside this process, with a real VEH."""

    def __init__(
        self,
        pe_path: Path,
        gamma: GammaSource,
        *,
        phase: str = "boot",
        cool_ms: int = 0,
        alt_gamma: Optional[GammaSource] = None,
        alt_pages: Optional[Set[int]] = None,
    ) -> None:
        if phase not in ("boot", "run"):
            raise ValueError("phase must be boot or run")
        pe = parse(pe_path)
        layout = pe.layout()
        if layout["page_size"] != PAGE:
            raise ValueError("unsupported page size")
        self.pe_path = Path(pe_path)
        self.gamma = gamma
        self.phase = phase
        self.cool_ms = cool_ms
        self.n_pages = int(layout["n_pages"])
        data = set(layout.get("data_pages", []))
        state = set(layout.get("state_pages", []))
        self.kinds = [
            PageKind.DATA if i in data else
            PageKind.STATE if i in state else PageKind.CODE
            for i in range(self.n_pages)
        ]
        self.outside: Set[int] = set(layout.get("outside_pages", []))
        # A rebuilt module may rotate the stream for only part of the
        # pages.  The vendor runtime knows which pages kept the old
        # stream; the analyst does not — that is the "partial" cross-build
        # case, demonstrated live rather than only in the model.
        self.alt_gamma = alt_gamma
        self.alt_pages: Set[int] = set(alt_pages or ())

        self.blob = pe.text_pages()
        self.cipher = [self.blob[i * PAGE:(i + 1) * PAGE]
                       for i in range(self.n_pages)]
        self.state: List[str] = [_COLD] * self.n_pages
        self.last_touch: List[float] = [0.0] * self.n_pages
        self.faults = 0
        self.churn_events = 0
        self.last_exception_code: Optional[int] = None
        self.dispatch_errors: List[str] = []

        self._lock = threading.Lock()
        self._out_lock = threading.Lock()
        self._stop = threading.Event()
        self._cooler: Optional[threading.Thread] = None
        self._scratch = ctypes.create_string_buffer(PAGE)

        size = self.n_pages * PAGE
        base = winapi.kernel32.VirtualAlloc(
            None, size, winapi.MEM_COMMIT | winapi.MEM_RESERVE,
            winapi.PAGE_READWRITE,
        )
        if not base:
            raise OSError(winapi.last_error(), "VirtualAlloc failed")
        self.base = int(base)
        ctypes.memmove(self.base, self.blob, size)

        for page in range(self.n_pages):
            if self.kinds[page] is PageKind.DATA:
                continue
            if self.kinds[page] is PageKind.STATE and phase == "boot":
                self._protect(page, winapi.PAGE_READWRITE)
                self._write_page(page, bytes(PAGE))
                self.state[page] = _ZERO
                continue
            self._protect(page, winapi.PAGE_NOACCESS)

        self._veh = VehGuard(self._on_access_violation)
        self._veh.install()

    # -- low level ----------------------------------------------------------

    def _page_addr(self, page: int) -> int:
        return self.base + page * PAGE

    def _protect(self, page: int, protection: int) -> None:
        old = c_ulong(0)
        if not winapi.kernel32.VirtualProtect(
            c_void_p(self._page_addr(page)), PAGE, protection, byref(old)
        ):
            raise OSError(winapi.last_error(), "VirtualProtect failed")

    def _write_page(self, page: int, data: bytes) -> None:
        if len(data) != PAGE:
            raise ValueError("page-sized writes only")
        ctypes.memmove(self._page_addr(page), data, PAGE)

    def _read_page(self, page: int) -> bytes:
        return ctypes.string_at(self._page_addr(page), PAGE)

    # -- the exception handler ---------------------------------------------

    def _on_access_violation(self, address: int, code: int) -> bool:
        offset = address - self.base
        if offset < 0 or offset >= self.n_pages * PAGE:
            return False
        page = offset // PAGE
        with self._lock:
            if self.state[page] != _COLD:
                return False  # not ours to fix; let the chain continue
            if page in self.outside:
                return False  # outside the decryptor's domain, honestly
            try:
                self._protect(page, winapi.PAGE_READWRITE)
                keystream = self.gamma.gamma(page, PAGE)
                if self.alt_gamma is not None and page in self.alt_pages:
                    keystream = self.alt_gamma.gamma(page, PAGE)
                plain = _xor(self._read_page(page), keystream)
                self._write_page(page, plain)
                runtime = (winapi.PAGE_EXECUTE_READ
                           if self.kinds[page] is PageKind.CODE
                           else winapi.PAGE_READWRITE)
                self._protect(page, runtime)
                self.state[page] = _WARM
                self.last_touch[page] = time.perf_counter()
                self.faults += 1
                self.last_exception_code = code
                return True
            except Exception as exc:  # noqa: BLE001 - must never raise in a VEH
                self.dispatch_errors.append(repr(exc))
                return False

    # -- outbound events ----------------------------------------------------

    def _emit(self, payload: Dict[str, object]) -> None:
        with self._out_lock:
            try:
                sys.stdout.write(json.dumps(payload) + "\n")
                sys.stdout.flush()
            except (BrokenPipeError, OSError):
                self._stop.set()

    def _ack(self, seq: int, cmd: str, ok: bool, **fields: object) -> None:
        self._emit({"event": "ack", "seq": seq, "cmd": cmd, "ok": ok, **fields})

    # -- commands -----------------------------------------------------------

    def warm(self, seq: int, page: int) -> None:
        if page < 0 or page >= self.n_pages:
            self._ack(seq, "warm", False, error="page out of range")
            return
        if page in self.outside:
            self._ack(seq, "warm", False, page=page,
                      error="outside decryptor domain")
            return
        with self._lock:
            state = self.state[page]
        if state == _ZERO:
            self._ack(seq, "warm", False, page=page,
                      error="zero-mapped in this phase")
            return
        if state == _WARM:
            self._ack(seq, "warm", True, page=page, already_warm=True,
                      faults=self.faults)
            return
        self.last_exception_code = None
        started = time.perf_counter()
        try:
            winapi.memcpy_into(self._scratch, self._page_addr(page), PAGE)
        except OSError as exc:
            self._ack(seq, "warm", False, page=page, error=str(exc),
                      faults=self.faults,
                      handler_errors=self.dispatch_errors[-3:])
            return
        elapsed = time.perf_counter() - started
        with self._lock:
            state = self.state[page]
            code = self.last_exception_code
        self._ack(seq, "warm", state == _WARM, page=page, already_warm=False,
                  code=(f"0x{code:08X}" if code is not None else "none"),
                  dur_us=int(elapsed * 1e6), faults=self.faults)

    def set_phase(self, seq: int, phase: str) -> None:
        if phase not in ("boot", "run"):
            self._ack(seq, "phase", False, error="unknown phase")
            return
        with self._lock:
            if phase == self.phase:
                self._ack(seq, "phase", True, phase=phase, changed=False)
                return
            for page in range(self.n_pages):
                if self.kinds[page] is not PageKind.STATE:
                    continue
                self._protect(page, winapi.PAGE_READWRITE)
                if phase == "run":
                    self._write_page(page, self.cipher[page])
                    self._protect(page, winapi.PAGE_NOACCESS)
                    self.state[page] = _COLD
                else:
                    self._write_page(page, bytes(PAGE))
                    self.state[page] = _ZERO
            self.phase = phase
        self._ack(seq, "phase", True, phase=phase, changed=True)

    def stats(self, seq: int) -> None:
        with self._lock:
            counts = {
                "cold": sum(1 for s in self.state if s == _COLD),
                "warm": sum(1 for s in self.state if s == _WARM),
                "zero": sum(1 for s in self.state if s == _ZERO),
            }
            faults, churn, phase = self.faults, self.churn_events, self.phase
        self._ack(seq, "stats", True, faults=faults, churn_events=churn,
                  phase=phase, states=counts)

    # -- cooling (protection churn) ----------------------------------------

    def _cool_loop(self) -> None:
        idle_after = self.cool_ms / 1000.0
        while not self._stop.wait(0.05):
            now = time.perf_counter()
            for page in range(self.n_pages):
                with self._lock:
                    if (self.state[page] != _WARM
                            or now - self.last_touch[page] <= idle_after):
                        continue
                    try:
                        self._protect(page, winapi.PAGE_READWRITE)
                        self._write_page(page, self.cipher[page])
                        self._protect(page, winapi.PAGE_NOACCESS)
                    except Exception:  # noqa: BLE001
                        continue
                    self.state[page] = _COLD
                    self.churn_events += 1
                self._emit({"event": "churn", "page": page})

    # -- lifecycle -----------------------------------------------------------

    def start(self) -> None:
        if self.cool_ms:
            self._cooler = threading.Thread(target=self._cool_loop,
                                            name="page-cooling", daemon=True)
            self._cooler.start()

    def close(self) -> None:
        self._stop.set()
        if self._cooler is not None:
            self._cooler.join(timeout=2.0)
        self._veh.remove()
        winapi.kernel32.VirtualFree(c_void_p(self.base), 0,
                                    winapi.MEM_RELEASE)


def _parse_pages(spec: str) -> Set[int]:
    """Parse "0,1,2" or "0-43" into a page set."""
    pages: Set[int] = set()
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            lo, hi = chunk.split("-", 1)
            pages.update(range(int(lo), int(hi) + 1))
        else:
            pages.add(int(chunk))
    return pages


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="native.host")
    parser.add_argument("pe", type=Path)
    parser.add_argument("--nonce-hex", required=True)
    parser.add_argument("--build-id", default="")
    parser.add_argument("--build-bound", action="store_true")
    parser.add_argument("--phase", choices=("boot", "run"), default="boot")
    parser.add_argument("--cool-ms", type=int, default=0)
    parser.add_argument("--alt-nonce-hex", default="")
    parser.add_argument("--alt-build-id", default="")
    parser.add_argument("--alt-pages", default="",
                        help="pages kept on the old stream, e.g. '0-43'")
    args = parser.parse_args(argv)

    gamma = GammaSource(bytes.fromhex(args.nonce_hex),
                        args.build_id.encode("utf-8"),
                        build_bound=args.build_bound)
    alt_gamma = None
    if args.alt_nonce_hex:
        alt_gamma = GammaSource(
            bytes.fromhex(args.alt_nonce_hex),
            args.alt_build_id.encode("utf-8"),
            build_bound=args.build_bound,
        )
    host = ProtectedHost(args.pe, gamma, phase=args.phase,
                         cool_ms=args.cool_ms,
                         alt_gamma=alt_gamma,
                         alt_pages=_parse_pages(args.alt_pages))
    host.start()
    host._emit({
        "event": "ready",
        "pid": winapi.kernel32.GetCurrentProcessId(),
        "base": f"0x{host.base:x}",
        "n_pages": host.n_pages,
        "page_size": PAGE,
        "phase": host.phase,
        "outside_pages": sorted(host.outside),
    })
    try:
        for line in sys.stdin:
            parts = line.split()
            if not parts:
                continue
            # Protocol: "<CMD> [<arg>] <seq>" — the trailing integer is
            # always the sequence number the ack must echo.
            cmd = parts[0].upper()
            if cmd in ("WARM", "PHASE") and len(parts) == 3:
                arg, seq = parts[1], parts[2]
            elif cmd in ("STATS", "QUIT") and len(parts) == 2:
                arg, seq = None, parts[1]
            else:
                self_ack_bad(host, parts)
                continue
            try:
                seq = int(seq)
            except ValueError:
                self_ack_bad(host, parts)
                continue
            if cmd == "WARM":
                try:
                    page = int(arg)
                except (TypeError, ValueError):
                    host._ack(seq, "warm", False, error="bad page")
                    continue
                host.warm(seq, page)
            elif cmd == "PHASE":
                host.set_phase(seq, str(arg))
            elif cmd == "STATS":
                host.stats(seq)
            elif cmd == "QUIT":
                host._ack(seq, "quit", True)
                break
    finally:
        host.close()
    return 0


def self_ack_bad(host: "ProtectedHost", parts: List[str]) -> None:
    cmd = parts[0].lower() if parts else "?"
    host._ack(0, cmd, False, error="bad command")


if __name__ == "__main__":
    raise SystemExit(main())