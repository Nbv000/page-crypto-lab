# The native layer: what actually happens

The model in `veil/` and the analyst toolkit in `bypass/` are portable
and deliberately synthetic. This document is about the third layer,
`native/`: a **real Windows realization** of the same mechanism, run by
`examples/native_demo.py` and exercised by `tests/test_native_live.py`.

It uses no compiler, no third-party packages and no committed binaries:
the protected process is this Python interpreter, the PE file is emitted
at run time by `native/pe.py`, and every OS call goes through
`ctypes` (part of the standard library).

## Fidelity table

| claim | in the model | in the native layer | status |
|---|---|---|---|
| a cold page is inaccessible | `if cold:` in Python | `PAGE_NOACCESS` on a committed region; `VirtualQueryEx` reports it, `ReadProcessMemory` returns `ERROR_PARTIAL_COPY` (299) | **real OS state** |
| the decryptor runs in-process | `_handler()` appends to a log | `AddVectoredExceptionHandler` registers a Python callback; ntdll dispatches a genuine `EXCEPTION_ACCESS_VIOLATION` (`0xC0000005`) to it | **real exception dispatch** |
| warming is a real access | `process.read()` calls the model's fault branch | the host's own thread performs `msvcrt.memcpy` from the page; the CPU faults, the handler decrypts, `EXCEPTION_CONTINUE_EXECUTION` resumes the memcpy | **real hardware fault** |
| plaintext becomes visible | dataclass field | decrypted page, read from a *different process* with `ReadProcessMemory` | **real cross-process read** |
| protection changes | a page moves into a `set` | `VirtualProtect`: `NOACCESS` → `READWRITE` (decrypt) → `EXECUTE_READ` (code) / `READWRITE` (state) | **real protection churn** |
| idle pages re-encrypt | `cool_after` counter | a background thread rewrites the cipher and re-applies `NOACCESS`; observable from outside via `VirtualQueryEx` | **real** |
| keystream recovery | cipher XOR plain | cipher page from the PE on disk XOR plaintext from the live process, byte-exact across two independent processes | **real arithmetic over real bytes** |
| independent process | second dataclass instance | second OS process with its own region base, discovered from its ready line (no addresses assumed) | **real** |
| shipped file | `PackedImage` dataclass | valid PE32+ on disk (`.text` ciphertext, `.rdata` layout table), parseable by external tooling | **real file format** |
| residual / outside pages | a `set` in the model | host refuses the warm before dereferencing; no plaintext is produced, and the gap stays in the ledger | honest boundary |
| state phases | `BOOT` / `RUN` strings | zero-mapped RW pages at boot; cipher + `NOACCESS` after `PHASE run` | **real memory state** |

A verbatim warm acknowledgement from a demo run:

```json
{"event":"ack","seq":1,"cmd":"warm","ok":true,"page":0,
 "already_warm":false,"code":"0xC0000005","dur_us":595,"faults":1}
```

## The host protocol

`python -m native.host <pe> --nonce-hex <hex> [--build-id ...]
[--build-bound] [--phase boot|run] [--cool-ms N] [--alt-* ...]`

The host prints a `ready` JSON line with its PID, protected region base
and page count. Commands are newline-delimited on stdin; each command
carries a trailing sequence number echoed by its `ack`:

    WARM <page> <seq>     # the host faults the page itself
    PHASE <boot|run> <seq>
    STATS <seq>
    QUIT <seq>

Out-of-band events (`churn`) can interleave; the analyst drains lines
until it sees the `ack` for its own sequence number. It never guesses a
module address or a page's protection — both come from the OS.

`native/analyst.py` implements the `ProtectedProcess` contract
(`read`, `page_state`, `set_phase`), pinned as a `TargetAdapter` Protocol
in `bypass/target.py`. That is why `bypass.recover.harvest`,
`verify_against_process`, `OfflineImage` and `crossbuild_test` are
**unmodified**: the same pipeline runs against the model and against a
real process.

## ctypes hazards worth knowing

These are the traps that turn a lab like this from "works on my machine"
into a crash, and they are the reason `tests/test_winapi_contract.py`
exists:

1. **`EXCEPTION_RECORD.ExceptionInformation` is `ULONG_PTR[15]`**, i.e.
   pointer-sized. Declare it as `c_ulong * 15` and the 64-bit fault
   address is silently truncated to 32 bits; the handler decides the
   fault is not in its region, returns `CONTINUE_SEARCH`, and the
   process dies on an unhandled access violation. The same trap applies
   to every handle/address-returning function's `restype` (all pinned to
   `c_void_p` here).
2. **Keep the `WINFUNCTYPE` object alive** for as long as the VEH is
   registered. If the callback wrapper is garbage-collected while ntdll
   still holds the function pointer, the next exception jumps into
   freed memory. `VehGuard` holds the reference for its whole lifetime.
3. **Never raise inside a VEH callback**, and guard against recursion: a
   fault raised by the handler's own writes would otherwise re-enter it
   forever. `VehGuard._handler` is total and returns `CONTINUE_SEARCH`
   on anything unexpected.
4. **Fault from a foreign call with the GIL released.** `msvcrt.memcpy`
   through ctypes is such a call: the CPU faults in user mode, the
   callback trampoline re-acquires the GIL, and the faulting instruction
   is retried after the page is decrypted. `ctypes.string_at` on a
   `NOACCESS` page, by contrast, faults with the GIL held and is a much
   less forgiving place to run Python.
5. **Build IDs are bytes**, not strings: `GammaSource` hashes them.
   CLI arguments are `.encode("utf-8")`-ed before use.

## What is deliberately *not* claimed

The native layer is faithful to the *mechanics*, not a clone of any
product's implementation:

* **Keystream**: SHA-256 counter mode in generated Python stands in for
  whatever derivation a real protector uses (often virtualized code).
  Known-plaintext recovery does not depend on the algorithm.
* **Derivation inputs**: passed to the host process by the launcher;
  they are not embedded in the shipped PE. The file contains cipher
  pages and the page-role table only, so "no key material was extracted"
  is literally true of the artifact.
* **Warming**: a genuine load by the host thread, not an APC queued to
  a scratch stub. The decisive lesson — *make the target fault for
  itself, never fabricate exception state* — is the same.
* **Handle revocation**: in the motivating engagement the protection
  invalidated the analyst's handles. Here the analyst drops its own
  handle mid-run to exercise `reopen + retry`; the recovery path is
  demonstrated, the external cause is not.
* **The PE is a container**: its header and sections are valid and
  externally parseable, but its entry point is not executed. The host
  maps the sections and runs the protection mechanics around them.

## Defender's side

The same observables are detection signals: a single thread producing
one-page fault storms, protection churn as pages warm and cool, a live
VEH that owns an unusual range, and repeated cross-process reads of
pages that just changed protection. Known-plaintext recovery is cheap
to defeat by binding the keystream to build identity — the
`portable / not-portable / partial` classification in the demo measures
exactly how well a scheme does that.
