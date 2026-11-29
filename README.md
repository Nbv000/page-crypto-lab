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

The repository is two halves of one story:

| half | role | contents |
|---|---|---|
| `veil/` | the **protector** (vendor side) | deterministic per-page keystreams, a page-wise packer, a simulated protected process with an on-demand decryptor |
| `bypass/` | the **analyst** (research side) | known-plaintext keystream recovery, real-fault page warming, an offline image + ledger rebuild, a cross-build portability classifier with a fail-closed sha-gate |

Everything is synthetic and self-contained: **no real binaries, no real
targets, no vendor names, no platform APIs** — plain Python (>= 3.10),
standard library only. The methodology was developed during an authorized
engagement; identifying details are deliberately absent
([docs/ETHICS.md](docs/ETHICS.md)).

## Quick start

    python examples/demo.py      # end-to-end narrative demo
    python tools/run_tests.py    # full offline test suite (36 tests)

## What the demo proves

1. **Cold pages decrypt transparently.** A read of an encrypted page
   faults into the process's own handler, which decrypts and re-arms the
   access — the caller never sees the fault, the log does.
2. **The keystream falls to known plaintext.** Cipher (shipped file) XOR
   plaintext (observed in memory), per page. Harvest by making the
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
[docs/NATIVE_LAYER.md](docs/NATIVE_LAYER.md).

## Layout

    page-crypto-lab/
    |-- veil/                     # the protector (vendor side)
    |   |-- keystream.py          # deterministic per-page gamma
    |   |-- packer.py             # page-wise encryption at rest
    |   |-- process.py            # simulated process + on-demand decryptor
    |   `-- synth.py              # synthetic module generator
    |-- bypass/                   # the analyst side
    |   |-- recover.py            # known-plaintext recovery + sha-gated table
    |   |-- offline_image.py      # offline rebuild + honest ledger
    |   `-- crossbuild.py         # portable / not-portable / partial verdicts
    |-- examples/demo.py          # end-to-end narrative demo
    |-- tests/                    # 36 tests, stdlib unittest
    |-- tools/run_tests.py
    `-- docs/                     # methodology, ledger, mapping, porting, ethics

## Deliberately not included

* any real target: names, hashes, offsets, keystreams, samples;
* working code that touches third-party processes;
* anything whose value depends on a specific vendor's mistakes.

## License

MIT — see [LICENSE](LICENSE).
