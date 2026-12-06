"""The analyst side of the native layer: read the target from outside.

``NativeTarget`` talks to a ``native.host`` child process and implements
exactly the contract ``veil.process.ProtectedProcess`` exposes
(``read`` / ``page_state`` / ``set_phase``), so :func:`bypass.recover.harvest`,
:func:`bypass.recover.verify_against_process` and
:class:`bypass.offline_image.OfflineImage` run against it unchanged.

The mapping to the real engagement is deliberate and one-to-one:

* *observing a cold page* — ``VirtualQueryEx`` reports ``PAGE_NOACCESS``,
  and a direct ``ReadProcessMemory`` fails with ``ERROR_PARTIAL_COPY``;
  the kernel copy path never runs the target's user-mode handler, so an
  outside read cannot warm anything (hypothesis N1 in the ledger);
* *warming* — ``request_warm`` asks the target to fault the page itself
  (its own thread, its own handler), then the plaintext is read back
  with ``ReadProcessMemory``.  The target does the work; we collect;
* *handle revocation tolerance* — reads retry with a reopened handle.
  In the real target, revocation came from the protection; here the
  analyst drops the handle itself — the recovery path, not the cause,
  is what is demonstrated.

The address of the protected region is not assumed: it is read from the
host's ready line, exactly like discovering a module base from outside.
"""

from __future__ import annotations

import ctypes
import json
import queue
import subprocess
import sys
import threading
import time
from ctypes import byref, c_size_t, c_void_p
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from veil.packer import PAGE, PageKind
from veil.process import UnrecoverableFault

from native import winapi

ROOT = Path(__file__).resolve().parents[1]


class HostError(RuntimeError):
    """The host refused or failed a request."""


def _pump(stdout, sink: "queue.Queue[Optional[str]]") -> None:
    """Drain host stdout in a thread so reads can have deadlines."""
    try:
        for raw in stdout:
            sink.put(raw.rstrip("\r\n"))
    except Exception:  # pragma: no cover - pipe closed during teardown
        pass
    finally:
        sink.put(None)


class NativeTarget:
    """A live ``native.host`` process seen from another process."""

    def __init__(
        self,
        proc: subprocess.Popen,
        base: int,
        n_pages: int,
        image,
        lines: "queue.Queue[Optional[str]]",
    ) -> None:
        self.proc = proc
        self.base = base
        self.n_pages = n_pages
        self.image = image
        self.phase = "boot"
        self.events: List[Dict[str, object]] = []
        self._lines = lines
        self._seq = 0
        self._handle: Optional[int] = None
        self._fault_count = 0
        self._ensure_handle()

    # -- launch ------------------------------------------------------------

    @classmethod
    def launch(
        cls,
        pe_path: Path,
        *,
        nonce_hex: str,
        build_id: str = "",
        build_bound: bool = False,
        phase: str = "boot",
        cool_ms: int = 0,
        image=None,
        alt_nonce_hex: str = "",
        alt_build_id: str = "",
        alt_pages: str = "",
    ) -> "NativeTarget":
        """Start a host process and wait for its ready line."""
        cmd = [sys.executable, "-u", "-m", "native.host", str(pe_path),
               "--nonce-hex", nonce_hex, "--phase", phase]
        if build_id:
            cmd += ["--build-id", build_id]
        if build_bound:
            cmd += ["--build-bound"]
        if cool_ms:
            cmd += ["--cool-ms", str(cool_ms)]
        if alt_nonce_hex:
            cmd += ["--alt-nonce-hex", alt_nonce_hex,
                    "--alt-build-id", alt_build_id, "--alt-pages", alt_pages]
        proc = subprocess.Popen(
            cmd, cwd=str(ROOT), stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        lines: "queue.Queue[Optional[str]]" = queue.Queue()
        threading.Thread(target=_pump, args=(proc.stdout, lines),
                         daemon=True, name="host-stdout").start()
        try:
            ready = lines.get(timeout=20.0)
            if ready is None:
                raise HostError("host closed stdout before ready")
            hello = json.loads(ready)
            if hello.get("event") != "ready":
                raise HostError(f"host did not say ready: {ready!r}")
        except Exception:
            proc.kill()
            stderr = proc.stderr.read() if proc.stderr else ""
            raise HostError(f"host failed to start: {stderr.strip()}")
        if image is None:
            from native.pe import pe_image
            image = pe_image(Path(pe_path))
        target = cls(proc, int(hello["base"], 16), int(hello["n_pages"]),
                     image, lines)
        target.phase = str(hello.get("phase", phase))
        target.events.append(hello)
        return target

    # -- command channel ----------------------------------------------------

    def _send(self, command: str) -> int:
        self._seq += 1
        if self.proc.stdin is None:
            raise HostError("host stdin is closed")
        self.proc.stdin.write(f"{command} {self._seq}\n")
        self.proc.stdin.flush()
        return self._seq

    def _wait_ack(self, seq: int, timeout: float = 30.0) -> Dict[str, object]:
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"no ack for seq {seq}")
            try:
                line = self._lines.get(timeout=remaining)
            except queue.Empty:
                raise TimeoutError(f"no ack for seq {seq}")
            if line is None:
                raise HostError("host closed its stdout")
            event = json.loads(line)
            self.events.append(event)
            if event.get("event") == "ack" and event.get("seq") == seq:
                if event.get("cmd") == "warm" and event.get("ok"):
                    self._fault_count = int(event.get("faults", 0))
                return event

    # -- handle management ---------------------------------------------------

    def _ensure_handle(self) -> int:
        if self._handle:
            return self._handle
        handle = winapi.kernel32.OpenProcess(
            winapi.PROCESS_QUERY_INFORMATION | winapi.PROCESS_VM_READ,
            False, self.proc.pid,
        )
        if not handle:
            raise OSError(winapi.last_error(), "OpenProcess failed")
        self._handle = int(handle)
        return self._handle

    def drop_handle(self) -> None:
        """Simulate the tool's handle being invalidated (reopen+retry path)."""
        if self._handle:
            winapi.kernel32.CloseHandle(c_void_p(self._handle))
            self._handle = None

    # -- raw cross-process reads ---------------------------------------------

    def raw_read(self, rva: int, length: int) -> Tuple[Optional[bytes], int]:
        """One ReadProcessMemory call, no warming, no retries.

        Returns ``(bytes, 0)`` or ``(None, winerror)`` — a cold page
        yields ``ERROR_PARTIAL_COPY`` (299), which is the point.
        """
        handle = self._ensure_handle()
        buf = ctypes.create_string_buffer(length)
        got = c_size_t(0)
        ok = winapi.kernel32.ReadProcessMemory(
            c_void_p(handle), c_void_p(self.base + rva), buf, length,
            byref(got),
        )
        if not ok:
            return None, winapi.last_error()
        return buf.raw[: got.value], 0

    def _query_protection(self, addr: int) -> Tuple[int, int]:
        mbi = winapi.MEMORY_BASIC_INFORMATION()
        ret = winapi.kernel32.VirtualQueryEx(
            c_void_p(self._ensure_handle()), c_void_p(addr), byref(mbi),
            ctypes.sizeof(winapi.MEMORY_BASIC_INFORMATION),
        )
        if not ret:
            raise OSError(winapi.last_error(), "VirtualQueryEx failed")
        return int(mbi.State), int(mbi.Protect)

    # -- the ProtectedProcess contract ---------------------------------------

    def page_state(self, rva: int) -> str:
        """Analyst-visible state of one page: cold / warm / data / zero-mapped."""
        page = self.image.page_at(rva).index
        kind = self.image.pages[page].kind
        if kind is PageKind.DATA:
            return "data"
        if kind is PageKind.STATE and self.phase == "boot":
            return "zero-mapped"
        state, protect = self._query_protection(self.base + page * PAGE)
        if state != winapi.MEM_COMMITTED or protect == winapi.PAGE_NOACCESS:
            return "cold"
        return "warm"

    def request_warm(self, page: int) -> bool:
        """Ask the target to fault the page itself. True if now warm."""
        if self.page_state(page * PAGE) != "cold":
            return True
        seq = self._send(f"WARM {page}")
        ack = self._wait_ack(seq)
        if ack.get("ok"):
            return True
        error = str(ack.get("error", ""))
        if "outside" in error:
            raise UnrecoverableFault(
                f"page {page} is outside the decryptor's domain"
            )
        if "zero-mapped" in error:
            return False
        raise HostError(f"warm failed: {error or ack}")

    def read(self, rva: int, length: int) -> bytes:
        """Read target memory the way the model's analyst does.

        Cold pages are warmed first — by the target, through a real
        fault — then the whole span is read with ReadProcessMemory,
        reopening the handle on failure and retrying.
        """
        if rva < 0 or length <= 0:
            raise ValueError("rva must be >= 0 and length > 0")
        end = rva + length
        if end > self.n_pages * PAGE:
            raise IndexError(f"read past image end (0x{end:x})")
        for page in range(rva // PAGE, (end - 1) // PAGE + 1):
            if self.page_state(page * PAGE) == "cold":
                self.request_warm(page)
        last_error = 0
        for attempt in range(3):
            data, err = self.raw_read(rva, length)
            if data is not None:
                return data
            last_error = err
            if attempt == 0:
                self.drop_handle()  # the reopen+retry recovery path
        raise OSError(last_error, "ReadProcessMemory failed after retries")

    # -- phase control ---------------------------------------------------------

    def set_phase(self, phase: str) -> None:
        if phase not in ("boot", "run"):
            raise ValueError(f"unknown phase {phase!r}")
        seq = self._send(f"PHASE {phase}")
        ack = self._wait_ack(seq)
        if not ack.get("ok"):
            raise HostError(f"phase change failed: {ack}")
        self.phase = phase

    # -- introspection ----------------------------------------------------------

    @property
    def fault_count(self) -> int:
        return self._fault_count

    def stats(self) -> Dict[str, object]:
        seq = self._send("STATS")
        ack = self._wait_ack(seq)
        self._fault_count = int(ack.get("faults", 0))
        return ack

    # -- lifecycle -------------------------------------------------------------

    def close(self) -> None:
        try:
            if self.proc.poll() is None and self.proc.stdin is not None:
                try:
                    seq = self._send("QUIT")
                    self._wait_ack(seq, timeout=5.0)
                except Exception:
                    pass
        finally:
            if self._handle:
                winapi.kernel32.CloseHandle(c_void_p(self._handle))
                self._handle = None
            if self.proc.poll() is None:
                self.proc.kill()
            self.proc.wait(timeout=10)
            for stream in (self.proc.stdin, self.proc.stdout,
                           self.proc.stderr):
                try:
                    if stream is not None:
                        stream.close()
                except OSError:
                    pass
