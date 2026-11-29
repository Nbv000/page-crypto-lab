# Model -> native layer mapping

The lab is pure Python by design; this note maps each model concept to
the native mechanism it abstracts, for readers who want the
correspondence.

| model (`veil` / `bypass`) | native concept |
|---|---|
| `ProtectedProcess`, pages | a module mapped into a process, page-granular protection |
| cold page (`page_state == "cold"`) | NOACCESS page holding ciphertext |
| `ColdPageFault` | the access violation raised by touching it |
| `_handler` (log -> decrypt -> warm) | the in-process exception handler: decrypt, change protection, continue execution |
| `read()` transparency | the fault is swallowed by the handler and the access restarts |
| warming via `read` | making a thread of the process perform a real load from the page — e.g. by queuing an asynchronous procedure call to a stub that dereferences the target address |
| `cool_after` | re-encryption of idle pages (protection churn) |
| `outside_decryptor` | pages the handler does not own — the honest residual |
| state pages, boot/run | plaintext that exists only in a specific process phase; zero-mapped otherwise |
| `cipher from the shipped file` | reading the encrypted region from the on-disk image |
| `verify_against_process` | cross-process byte-exact verification |
| `GammaTable.save/load` + sha-gate | keystream registry keyed by file digest; fail-closed |
| `crossbuild_test` | offline classification of a new build: portable / not-portable / partial |

**Scope note.** This document describes mechanisms at the conceptual
level, for defenders and sanctioned researchers. The repository contains
no code that operates against third-party processes; reproducing the
native column against software you do not own is your responsibility and
your authorization's problem.
