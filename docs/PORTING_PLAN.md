# Porting plan: from synthetic lab to generic tooling

The lab started deliberately synthetic. This is the plan for growing it
into reusable, still-sanitized tooling — in priority order, with the
realized items marked.

## 1. Algorithms are already target-agnostic — done

Recovery, offline rebuild and classification consume only
(cipher page, plain page) pairs and page tables. Nothing in `bypass/`
knows about a specific protector.

## 2. Define the target adapter — done (realized shape)

The de-facto contract turned out to be the one `harvest` consumes, and
it is now pinned as `bypass/target.py::TargetAdapter`:

```python
class TargetAdapter(Protocol):
    def read(self, rva: int, length: int) -> bytes: ...
    def page_state(self, rva: int) -> str: ...   # cold / warm / data / zero-mapped
```

`veil.process.ProtectedProcess` is the reference implementation;
`native.analyst.NativeTarget` is a second one, running against a real
process (real faults, `ReadProcessMemory`, reopen+retry). Any
*authorized* lab target is a third.

## 3. Property tests over generated protectors

The suite already covers the mechanism dimensions (position- vs
build-bound, state pages, residuals, partial rotation — now also live,
in `tests/test_native_live.py`). Extend it with randomized page
layouts, cooling schedules, and keystream lengths.

## 4. Reporting — partial

`examples/native_demo.py` emits a machine-readable report
(`examples/out/native_report.json`, uploaded as a CI artifact on the
Windows runner); the model demo still prints prose only.

## 5. Sanitization audit before anything public

* grep the tree for target names, hashes, constants, paths;
* no real keystreams, dumps, or binaries in git history — generated PE
  files are written under `examples/out/` (gitignored), so the repo
  never carries an executable;
* the model demo runs from a clean checkout with the standard library
  only, everywhere; the native demo needs only a 64-bit Windows Python
  — still no third-party packages.

## 6. CI — done, two floors

`.github/workflows/tests.yml` runs the suite on Python 3.10–3.13
(ubuntu-latest) for every push and pull request, plus a
`windows-latest` job that runs the full suite *including the live VEH
tests* and the native demo. The suite is fast (< 5 s model, ~3 s live).
