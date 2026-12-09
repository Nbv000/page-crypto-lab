# page-crypto-lab

[![tests](https://github.com/Nbv000/page-crypto-lab/actions/workflows/tests.yml/badge.svg)](https://github.com/Nbv000/page-crypto-lab/actions/workflows/tests.yml)

Reverse-engineering a **page-granular code-protection scheme**: the
methodology, a synthetic reproduction of the mechanism, and the analyst
toolkit that recovers the plaintext without ever extracting a key.

The protection family studied here ships in real software (packers,
anti-tamper, anti-cheat): *module pages are encrypted at rest; an
in-process exception handler decrypts a page on the first access fault
and re-encrypts it later; the keystream is a deterministic function of
the page's offset in the module.* To a debugger-less outsider the code is
invisible — until you make the process decrypt it for you.

The repository is three layers of one story:

| layer | role | contents |
|---|---|---|
| `veil/` | the **protector** (vendor side) | deterministic per-page keystreams, a page-wise packer, a simulated protected process with an on-demand decryptor |
| `bypass/` | the **analyst** (research side) | known-plaintext keystream recovery, real-fault page warming, an offline image + ledger rebuild, a cross-build portability classifier with a fail-closed sha-gate |
| `native/` | the **live floor** (Windows) | a real PE32+ emitter, a protected host process whose decryptor is a genuine vectored exception handler, and a cross-process reader using `ReadProcessMemory` |

Everything is self-contained and standard-library only. The model
(`veil/` + `bypass/`) is pure Python (>= 3.10) and runs anywhere. The
native layer runs the *same* methodology against the real OS — real
access violations on `PAGE_NOACCESS` pages, real exception dispatch,
real cross-process reads — on Windows 64-bit, with **no compiler, no
third-party packages and no binaries in git**: the PE file is emitted at
run time and the host process is the Python interpreter itself. No real
binaries, no real targets, no vendor names. The methodology was
developed during an independent, self-directed research project;
identifying details are deliberately absent
([docs/ETHICS.md](docs/ETHICS.md)).

## Quick start

    python examples/demo.py        # end-to-end model demo (portable)
    python examples/native_demo.py # the same route against real page faults (Windows x64)
    python tools/run_tests.py      # full offline test suite (58 tests; live VEH tests on Windows)
    python tools/inspect_pe.py out/target.exe   # static triage of a generated PE

## What the demo proves

1. **Cold pages decrypt transparently.** A read of an encrypted page
   faults into the process's own handler, which decrypts and re-arms the
   access — the caller never sees the fault, the log does.
2. **The keystream falls to known plaintext.** Cipher (shipped file)
   XOR plaintext (observed in memory), per page. Harvest by making the
   process warm pages itself — real faults, never fabricated exception
   state.
3. **Determinism is a claim you verify, not assume.** A table recovered
   from one process is byte-exact on an independent process: the stream
   is a function of the page offset, not of the run.
4. **Assumptions are flagged.** Pages recovered under an unproven
   hypothesis ("memory reads as zeros") enter the ledger as *assumed*,
   never silently mixed with verified entries.
5. **Offline rebuild with an honest ledger.** Covered ranges are
   readable, the rest raises `NoAccessException`; coverage and residuals
   are quantified, not hidden.
6. **Rebuild handling is classification, not guesswork.** A new build is
   verdicted *portable / not-portable / partial* from a small plaintext
   sample, and a sha-gate refuses to apply a table to the wrong file.

## What the live demo proves (Windows)

`examples/native_demo.py` repeats every claim above against the real
operating system, and adds evidence the model cannot express
([full fidelity table](docs/NATIVE_LIVE.md)):

* a cold page is a **real** `PAGE_NOACCESS` page: `ReadProcessMemory`
  from another process fails with `ERROR_PARTIAL_COPY` (299) until the
  target has decided to decrypt it itself;
* the decryptor is a **real** vectored exception handler: every warm
  produces a genuine `EXCEPTION_ACCESS_VIOLATION` (`0xC0000005`) that
  ntdll dispatches to it, and the faulting instruction resumes on
  decrypted memory;
* protection churn is **real** idle re-encryption, observable from
  outside through `VirtualQueryEx`;
* the numbers are **measured**: per-warm latency, harvest throughput and
  coverage are printed by the run and summarized in
  [docs/MEASUREMENTS.md](docs/MEASUREMENTS.md) (median ≈ 0.6 ms per
  page in the reference run).

The same `harvest` / `verify` / `OfflineImage` / `crossbuild_test`
pipeline drives both floors: `native/analyst.py` implements the same
`TargetAdapter` contract as the model
(`bypass/target.py`, `veil/process.py`).

## The transferable part

The individual tricks are secondary; the process is the artifact:

* **hypothesis ledger** — every claim gets a falsifiable test; closed
  hypotheses are recorded, not deleted
  ([docs/HYPOTHESIS_LEDGER.md](docs/HYPOTHESIS_LEDGER.md));
* **effect-based acceptance** — "the tool ran" is not "the scheme is
  broken"; byte-exact agreement with an independent process is;
* **fail-closed defaults** — integrity gates refuse rather than warn;
* **make the target do the work** — the pivotal redesign: instead of
  emulating the protector's exception flow (which crashed the first
  attempt), force *real* faults and let the process's own handler do the
  decryption.

Full write-up: [docs/METHODOLOGY.md](docs/METHODOLOGY.md). The mapping
from model concepts to native primitives:
[docs/NATIVE_LAYER.md](docs/NATIVE_LAYER.md) — and the layer that now
*implements* those primitives for real: [docs/NATIVE_LIVE.md](docs/NATIVE_LIVE.md).

## Layout

    page-crypto-lab/
    |-- veil/                     # the protector (vendor side, model)
    |   |-- keystream.py          # deterministic per-page gamma
    |   |-- packer.py             # page-wise encryption at rest
    |   |-- process.py            # simulated process + on-demand decryptor
    |   `-- synth.py              # synthetic module generator
    |-- bypass/                   # the analyst side (model + native)
    |   |-- recover.py            # known-plaintext recovery + sha-gated table
    |   |-- offline_image.py      # offline rebuild + honest ledger
    |   |-- crossbuild.py         # portable / not-portable / partial verdicts
    |   `-- target.py             # the TargetAdapter contract both floors share
    |-- native/                   # the live floor (Windows x64, stdlib ctypes)
    |   |-- winapi.py             # explicit ctypes prototypes (pointer-safety pinned)
    |   |-- veh.py                # real vectored exception handler installation
    |   |-- pe.py                 # PE32+ emitter / parser ("shipped file")
    |   |-- entropy.py            # page-window entropy (static triage)
    |   |-- host.py               # protected process: python -m native.host
    |   `-- analyst.py            # cross-process reader (RPM, warming, reopen+retry)
    |-- examples/demo.py          # end-to-end model demo
    |-- examples/native_demo.py   # end-to-end live demo with measured numbers
    |-- tests/                    # 58 tests, stdlib unittest
    |-- tools/run_tests.py
    |-- tools/inspect_pe.py       # static triage of a generated PE
    `-- docs/                     # methodology, ledger, native layer, measurements, porting, ethics

## Deliberately not included

* any real target: names, hashes, offsets, keystreams, samples;
* working code that touches third-party processes — the native layer
  only ever talks to host processes this repository generates;
* binaries of any kind: the shipped PE is emitted at run time and
  gitignored, and no key material is embedded in it;
* anything whose value depends on a specific vendor's mistakes.

## License

MIT — see [LICENSE](LICENSE).
