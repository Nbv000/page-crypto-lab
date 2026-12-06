# Measurements

Two kinds of numbers live here: **measured** (produced by the native
demo on the machine that ran it, reproducible with
`python examples/native_demo.py`, which also writes
`examples/out/native_report.json`), and **anonymized aggregates** from
the authorized engagement that motivated the methodology — target
identifying details withheld, methodology noted where it differs.

## Measured: the native demo

Reference run: Windows 10 19045 x64, 4 vCPU, CPython 3.13.5, 64-bit.
Target: 96 pages (92 encrypted, 4 plain data), page size 0x1000.

| quantity | value |
|---|---|
| cold page, direct `ReadProcessMemory` | fails, winerror 299 (`ERROR_PARTIAL_COPY`) |
| warm latency, in-target (fault → handler → resume) | median **568 µs**, min 442 µs, max ~2.4 ms, n=87 |
| harvest throughput (fault + cross-process read per page) | **~770 pages/s** (87 pages in 0.11 s) |
| faults handled by the target's own VEH | 1 per warmed page, code `0xC0000005` in every ack |
| cross-process determinism | 87/87 pages byte-exact on an independent process |
| offline rebuild | 91/92 encrypted pages (98.9%), byte-exact vs the live process |
| protection churn | warm → cold after the idle timeout, re-observable from outside |
| cross-build verdicts (live) | build-bound: `not-portable` (0/91); position-bound: `portable` (87/87); partial rotation: `partial` (44/91) |

How they are measured: the host times the `memcpy` that faults
(including exception dispatch, decryption, protection flip and the
instruction retry) with `time.perf_counter()`; the demo aggregates the
`dur_us` fields of the warm acknowledgements. Throughput is the wall
time of the full harvest loop (fault + `ReadProcessMemory` + XOR + table
insert). These are microbenchmarks on shared hardware — treat them as
orders of magnitude, not records.

The per-page median under a millisecond is not a claim about the
protector family; it is what *this* toy handler costs. The interesting
number is the *shape*: a page costs one real fault, and nothing else.

## Anonymized aggregates from the engagement

Collected during the authorized analysis of a shipping protected
module (no product, vendor, hash, offset or timeline is published):

| quantity | value |
|---|---|
| pages warmed in one batch pass | 2,282 |
| keystream-table coverage of encrypted pages | ~99.7% (verified entries) |
| per-page decrypt→verify cycle, end-to-end | ~16 ms mean |
| residual | <0.3% of pages, characterized (outside handler domain + state pages) |

The engagement numbers are not comparable one-to-one with the demo:
that measurement includes a full round trip through the real handler
with its own accounting, cross-verification against a second live
process, and retry loops for handle revocation — not a tight
`memcpy` loop. What transfers is the structure: a fault per page, a
ledger that keeps verified and assumed apart, and acceptance by
byte-exact agreement on an independent process.

## Not published, on principle

Target or vendor names; file hashes; offsets and structure layouts of
any shipping binary; keystreams or tables recovered from real software;
memory dumps or images; build/account identifiers; anything whose value
depends on a specific vendor's mistakes. See `docs/ETHICS.md`.
