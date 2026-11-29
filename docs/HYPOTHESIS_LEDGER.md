# Hypothesis ledger

One row per claim about the protector, each with the test that closed it.
Closed rows stay — a ledger that forgets its dead ends re-tests them.

| # | hypothesis | falsifiable test | outcome | lesson |
|---|---|---|---|---|
| H1 | the cipher is a single constant XOR pad | decrypt two cipher pages with one stream | falsified | streams are page-local |
| H2 | the stream depends on the load address | compare recovered streams across processes with different ASLR bases | falsified | stream = f(page offset) — position-keyed, not address-keyed |
| H3 | the stream is per-run | recover a table on process A, verify byte-exact on independent process B | falsified | deterministic from the file |
| H4 | key material sits in memory as a raw schedule | scan writable regions for plausible symmetric key schedules | falsified | the "key" is virtualized code, not data |
| H5 | the decryptor can be invoked by fabricating exception records | build synthetic exception state and call the handler | **falsified the hard way (crash)** | never emulate the exception flow; make the target fault for real |
| H6 | several handlers participate in decryption | enumerate the process's registered exception handlers | falsified | a single live handler owns decryption; the rest are anti-debug or removed |
| H7 | import-name references to the protection API lead to the decryptor | resolve every static reference | falsified | resolver stubs; pointers only materialise on stack/heap at runtime |
| H8 | the encrypted region is uniformly code | classify every recovered page | falsified | plain RW data and state-dependent pages live inside it |
| H9 | every encrypted page can be warmed through the handler | batch-warm all cold pages | falsified | a small residual set lies outside the handler's domain |
| H10 | page plaintext is build-independent | compare a state-dependent page across process phases | falsified | a subset maps zero at boot and decrypts only in the running phase |
| H11 | the recovered table decrypts the next build | offline cross-build classification against a plaintext sample | family-dependent | portable vs build-bound is a property of the scheme; classify, don't assume |
| H12 | a static bridge exists from the host module to the protector | full reference scan of the host | falsified | bootstrap happens below static visibility |

## Reproducible in this lab

| row | where |
|---|---|
| H1, H2 | `tests/test_keystream.py` (per-page streams, build rotation) |
| H3 | `tests/test_recover.py::test_verify_against_independent_process` |
| H5 | `bypass/recover.py::harvest` docstring — real faults only |
| H9 | `tests/test_recover.py::test_unrecoverable_page_reported_not_recovered` |
| H10 | `tests/test_process.py::test_state_pages_zero_mapped_at_boot` |
| H11 | `tests/test_crossbuild.py` (all four verdicts) |
