# Methodology: how the protection was analyzed

This write-up documents the reasoning chain used against a page-granular
code protector during an authorized engagement, and how `veil/` +
`bypass/` reproduce it synthetically. Identifying details are withheld;
the lessons are not.

## 1. Setting and constraints

The target: a large native module whose code section ships encrypted.
Pages are NOACCESS while cold; on the first access the fault is handled
in-process, the page is decrypted and made executable, and execution
resumes. Pages re-encrypt when they cool down. The net effect: static
analysis sees ciphertext, and opportunistic memory dumping sees only the
handful of pages that happen to be warm.

Hard constraints on the analyst side:

* **no debugger** — the process is hostile to attach; anti-debug
  handlers are live;
* **read-mostly** — writes into the target risk crashes and detection;
* **the process must survive** — it is the only decryption oracle there
  is;
* **handles are revocable** — external reads must tolerate the target
  periodically invalidating the tool's handles (reopen + retry).

## 2. Ground rules

1. Every hypothesis is cheap; closure is expensive. Each claim is
   phrased so a single observable can falsify it.
2. Closed hypotheses are recorded, never deleted — the ledger is what
   keeps the search from looping (`docs/HYPOTHESIS_LEDGER.md`).
3. "The tool ran" is not "the scheme is broken". Acceptance is an
   effect: byte-exact plaintext agreement on an independent process.
4. Fail closed. Integrity gates (file digests, table digests) refuse to
   proceed on mismatch instead of warning.
5. The target is the oracle. Prefer making the process do the work over
   emulating the process doing the work.

## 3. Phase 0 — static triage

Map the file before touching a process. Section table, entropy per
region, and the basic question: *which bytes are ciphertext and which are
just compressed or packed data?* A page-granular scheme shows up as
uniformly high entropy, page-aligned, with sharp boundaries at section
edges. The output of this phase is a scope statement — the region to
explain — not a hypothesis about how it works.

## 4. Phase 1 — locating the decryptor

The decryptor must be reachable from inside the process, and the classic
registration points are few: exception-handler chains, thread entry
points, and import resolution. Enumerating the handler chain produced
the decisive observation: exactly **one** live handler was responsible
for page decryption; the others were anti-debug scaffolding or had been
removed after use.

A tempting alternative — chase references to the memory-protection API
used by the handler — was a dead end: every static reference resolved to
a resolver node whose pointers only materialised on the stack or heap at
runtime. Lesson: **enumerate registrations, don't chase names.**

## 5. Phase 2 — behaviour profile

With the handler known, the next step is a behaviour contract:

* a read of a cold page faults, the handler decrypts, changes page
  protection, and resumes — measurable end to end;
* decryption latency is small but non-zero, and pages re-encrypt after
  cooling (protection churn is observable from outside);
* the stream is stable across processes: two independent runs of the
  same file produce byte-identical plaintext for the same page. That
  single experiment closes the "per-run key" family and establishes
  *f(page offset)*.

External reads also revealed handle revocation on a timer: every read
path needs reopen + retry, and every experiment needs a liveness
watchdog.

## 6. Phase 3 — known-plaintext recovery

Once the stream is a deterministic function of page offset, recovery is
arithmetic: for each page, *keystream = cipher (file) XOR plaintext
(memory)*. The engineering is in the collection protocol:

* warm a page through the process (real fault), read the plaintext,
  pair it with the cipher page from the file;
* store pairs with a `verified` flag — ground truth from the handler vs
  assumption ("this RW page probably reads as zeros");
* verify on an independent process before trusting the table.

Coverage is then a number, not a feeling: verified pages / encrypted
pages, with the residual named and quantified.

## 7. Phase 4 — fault farming (the pivot)

Two approaches to warming arbitrary pages:

**Attempt 1 — emulate the exception.** Fabricate an exception record and
call the handler directly. It crashed inside the handler's virtualized
code: the handler does not merely read a fault record, it expects the
*real* faulting context, and fabricated state does not survive its
checks. (A tooling bug truncating a 64-bit address did not help either.)

**Attempt 2 — make the target fault for real.** Queue an asynchronous
procedure call to a tiny stub in our own scratch memory that performs a
real load from the target page address. The CPU raises a genuine access
violation; the process's own handler runs, decrypts, and resumes; the
APC completes cleanly. Batch this over every cold page with a liveness
watchdog and a cooldown-aware loop, and the entire code region warms
itself.

The generalisable lesson is the important one: **when the target has a
working oracle, drive the oracle — don't reimplement it.**

## 8. Phase 5 — offline rebuild

With a table, the shipped file becomes a plain image: `plain = cipher XOR
gamma` for covered pages, plus a ledger that records what is readable and
what is not. The ledger matters more than the image — it is what lets
downstream tools (a disassembler index, a diff, a symbol matcher) treat
gaps as gaps instead of garbage.

For the next build, classify rather than assume:

| verdict | meaning | action |
|---|---|---|
| `same-build` | identical file | nothing to port |
| `portable` | offset-keyed stream | reuse the table |
| `not-portable` | stream rotates per build | re-harvest |
| `partial` | some pages kept their stream | patch by anchors |

The classification consumes a *small* plaintext sample from the new
build; everything else stays offline. A sha-gated registry (table ↔
source file digest) makes the wrong pairing impossible rather than
merely discouraged.

## 9. Phase 6 — residual gap

Two residuals are structural, not bugs:

* **pages outside the decryptor's domain** — the handler simply does not
  own them; no amount of faulting will produce plaintext;
* **state-dependent pages** — plaintext exists only in one phase of the
  process (zero-mapped otherwise). Harvesting them in the wrong phase
  yields zeros, and a table built from zeros is silently wrong until a
  cross-check catches it.

Both are reported as numbers in the ledger. Chasing the last fraction
costs more than it returns once the remainder is characterised.

## 10. Transferable lessons

1. Write the hypothesis ledger first; it is the difference between
   research and flailing.
2. Verify determinism before building anything on top of it.
3. Distinguish verified facts from assumptions in the data model, not in
   the prose.
4. Fail closed on integrity; a warning that scrolls by is not a gate.
5. When an emulation crashes, ask what the target does that you cannot
   fake — then make the target do it.
6. Quantify the residual; "almost everything" is not a result.
7. Acceptance is an effect measured independently, never a log line.

## 11. What I'd do differently

* Instrument from hour one: a fault counter and a protection-churn meter
  would have shortened phase 2 considerably.
* Encode the ledger as data with a test per row, not as notes.
* Budget one redesign per novel technique — attempt 1 crashing was
  predictable in hindsight and cost a cycle.
* Verify cross-process determinism *before* harvesting at scale; a wrong
  assumption at that stage poisons the whole table.
