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

## Native layer (closed on the real OS, not the model)

| # | hypothesis | falsifiable test | outcome | lesson |
|---|---|---|---|---|
| N1 | an outside read can trigger the target's decryptor | `ReadProcessMemory` on a cold `PAGE_NOACCESS` page | **falsified** | the kernel copy path returns `ERROR_PARTIAL_COPY` without ever running the target's user-mode handler — only the target's own threads can fault it in |
| N2 | a cold page is indistinguishable from a warm one from outside | `VirtualQueryEx` on both | **falsified** | `PAGE_NOACCESS` vs `PAGE_EXECUTE_READ`/`READWRITE`; protection churn is externally observable |
| N3 | the fault → decrypt → resume loop can live in a pure-Python handler | register a ctypes VEH, fault via `msvcrt.memcpy` (GIL released) | **verified live** | a genuine `0xC0000005` dispatches to the handler; `EXCEPTION_CONTINUE_EXECUTION` resumes the faulting instruction |
| N4 | `EXCEPTION_RECORD.ExceptionInformation` can be declared as `ULONG[15]` | pass a 64-bit fault address through the struct | **falsified the hard way (crash)** | it is `ULONG_PTR[15]`; a 32-bit declaration silently truncates the fault address, the handler disowns the page, and the process dies — the pointer-size class of bugs that `tests/test_winapi_contract.py` now pins |
| N5 | a fault from inside a foreign call with the GIL released can be handled from Python | the N3 run under load, with a cooling thread active | **verified live** | the trampoline re-acquires the GIL cleanly; no deadlock, no lost exceptions |

## Reproducible in this lab

| row | where |
|---|---|
| H1, H2 | `tests/test_keystream.py` (per-page streams, build rotation) |
| H3 | `tests/test_recover.py::test_verify_against_independent_process` |
| H5 | `bypass/recover.py::harvest` docstring — real faults only |
| H9 | `tests/test_recover.py::test_unrecoverable_page_reported_not_recovered` |
| H10 | `tests/test_process.py::test_state_pages_zero_mapped_at_boot` |
| H11 | `tests/test_crossbuild.py` (all four verdicts) |
| N1 | `tests/test_native_live.py::test_cold_page_is_noaccess_and_unreadable_raw` |
| N2 | `tests/test_native_live.py::test_cooling_reencrypts_page` |
| N3, N5 | `tests/test_native_live.py::test_warm_is_a_real_access_violation` and the demo's warm acks (`code: 0xC0000005`) |
| N4 | `tests/test_winapi_contract.py::test_exception_information_is_pointer_sized` |
