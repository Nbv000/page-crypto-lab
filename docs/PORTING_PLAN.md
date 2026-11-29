# Porting plan: from synthetic lab to generic tooling

The lab is deliberately synthetic. This is the plan for growing it into
reusable, still-sanitized tooling — in priority order.

## 1. Algorithms are already target-agnostic

Recovery, offline rebuild and classification consume only
(cipher page, plain page) pairs and page tables. Nothing in `bypass/`
knows about a specific protector.

## 2. Define the target adapter

```python
class TargetAdapter(Protocol):
    def encrypted_pages(self) -> Sequence[PageRef]: ...
    def read_file_cipher(self, page: int) -> bytes: ...
    def read_memory(self, rva: int, length: int) -> bytes: ...
    def request_warm(self, rva: int) -> bool: ...   # real-fault warming
```

`veil.process.ProtectedProcess` is the reference implementation of this
interface; an adapter for an *authorized* lab target would be another.

## 3. Property tests over generated protectors

The suite already covers the mechanism dimensions (position- vs
build-bound, state pages, residuals, partial rotation). Extend it with
randomized page layouts, cooling schedules, and keystream lengths.

## 4. Reporting

Emit machine-readable harvest/verify/classify reports (the dataclasses
are already there) plus a human summary like `examples/demo.py`.

## 5. Sanitization audit before anything public

* grep the tree for target names, hashes, constants, paths;
* no real keystreams, dumps, or binaries in git history — the repo must
  start fresh, with no carry-over;
* the demo must run from a clean checkout with the standard library only.

## 6. CI — done

`.github/workflows/tests.yml` runs the suite on Python 3.10–3.13 for every
push and pull request; the suite is fast (< 5 s).
