# `qq` Agent Friction & Failure Dataset (`v0.7.3`)

An empirical log of recurring first-attempt agent friction patterns observed while authoring `48,934` LOC of the self-hosted compiler (`selfhost/src/`, 138 files), `14,387` LOC of the standard library (`std/`, 42 modules at `v0.7.3`), and the multi-language benchmark corpus (`bench/agent_cost/tasks/`). Inspired by `ilo`'s `JOURNEY.md`, this dataset records the natural code an agent reached for, the exact diagnostic code, the required workaround or language fix, the measured BPE token overhead per site (`o200k_base` / `cl100k_base` via `js-tiktoken 1.0.21`), and current resolution status (`FIXED` vs `OPEN — Wave 8E+`).

## Summary Matrix

| ID | Friction Pattern | Diagnostic | Status | Per-Site Workaround Cost (`o200k` / `cl100k`) | Retry Cost Impact |
| --- | --- | --- | --- | ---: | --- |
| `F01` | Disjoint mutable sub-slices of one array/buffer in a single call (`aead.seal(ss[0..32], ss[32..44], ...)`) | `E132` | `OPEN — Wave 8E+` (mitigated via `std/{aead,x25519}` `_str` helpers) | `+31` / `+31` tok | High (1 repair turn + copy loops) |
| `F02` | Fresh-owner scalar/optional field & `Vec`/`Buf` index projection (`_ = mk().n`, `mk().item != none`, `mk_vec()[i]`) | `E131` | `FIXED in v0.7.3` (M3b-4/5; borrowed/owner projections remain `E131`) | `+3` / `+3` tok | Eliminated for fresh scalar/optional/index projections |
| `F03` | Top-level `str` constants (`DATA = "..."`) rejected as non-const | `E124` | `OPEN — Wave 8E+` | `+4` / `+4` tok | High (common first-attempt fail on data fixtures) |
| `F04` | Optional equality `opt == none` / `none == opt` fails late in C11 emit | C11 emit | `FIXED in v0.7.3` (both orders + nested `?T` + owning temp drop) | `+2` / `+2` tok | Eliminated across all 6 backends |
| `F05` | Narrowing casts on typed expressions (`((i * 37 + 17) & 255) as byte`) | `E116` | `OPEN — Wave 8E+` | `+3` / `+3` tok | Medium (frequent in byte/crypto/parser loops) |
| `F06` | Unbraced `: a; b` inline multi-stmt & `: { ... }` syntax habits | `E017` / `E100` | `FIXED diag in v0.6.5` (rule intentional) | `+1` / `+1` tok | Medium (1 repair turn for Python/Rust transfer) |
| `F07` | 500-line per-file cap forcing artificial splits across dense modules | Policy (`<=500L`) | `POLICY — Ongoing` | Cross-module qual overhead | Low–Medium (loses `_`-private locality) |
| `F08` | `qq safety --json` aggregates transitive `std/` `trust` into user `unsafe_blocks` | `qq safety` | `FIXED in v0.7.3` | `+80..250` tok/task if avoiding `std/` | Eliminated (`-718` `o200k` tok across 4 tasks via `root_unsafe_blocks`/`root_uses_mem`) |
| `F09` | Explicit `use` boilerplate & rvalue/discard owner leaks (M3b-1/2/3) | `E131` / leak | `FIXED in v0.7.0–v0.7.2` | `+1` / `+1` tok (+ temp vars) | Eliminated (`-99.7%` explicit `use` in `std/`) |
| `F10` | Untyped integer constant narrowing (`MAX = 255` used as `byte`/`word`/`f64`) | `E116` | `FIXED in v0.6.6` | `+4` / `+4` tok | Eliminated (`-485` `o200k` tok in `std/` sweep) |
| `F11` | Disjoint sibling-field borrows & missing invalidation location | `E130` | `FIXED in v0.6.1 + v0.7.1` | `+7` / `+7` tok (clone workaround) | Eliminated (`mutation: {file,line,col}` added) |
| `F12` | Contextual contract keywords colliding with `req`/`ens`/`inv` identifiers | `E011` / `E012` | `FIXED in v0.6.4` (`with` still reserved) | `+1` / `+1` tok | Eliminated across `std/http`, `std/h2`, `selfhost/` |
| `F13` | Nested generic `>>` / `>>=` lexing as shift operators | `E011` | `FIXED in v0.6.6` | `+1` / `+1` tok | Eliminated (`Box<Pair<uint, int>>` works bare) |
| `F14` | Exhaustive `bool` match, `else trap()`/`else { ... }`, and OR-pattern binds | `E107` / `E018` | `FIXED in v0.6.5–v0.7.1` | `+4` / `+4` tok | Eliminated (dead `_:` arms no longer needed) |

## Open Friction Patterns (`OPEN — Wave 8D+`)

### `F01` — Disjoint Mutable Sub-Slices of One Buffer in a Single Call (`E132`, `OPEN — Wave 8D+`)

- **Observed during:** Pure-`qq` cryptography (`std/aead.qq`, `std/x25519.qq`, `std/pq.qq`) and packet slicing where key, nonce, and output slices come from non-overlapping sub-ranges of a single `byte[64]` shared-secret buffer.
- **Natural first attempt (`29` `o200k` / `30` `cl100k`):** `aead.seal(ss[0..32], ss[32..44], aad[..], pt[..], ct[..], tag[..])?`
- **Live diagnostic (`v0.7.2`):** `E132: cannot borrow 'ss' as mutable while also borrowed in the same call` (because `[]byte` parameters are mutable slices and `safety_alias` tracks base variable `ss` without proving constant range disjointness `0..32` vs `32..44`).
- **Required workaround (`60` `o200k` / `61` `cl100k`, `+31` tokens):** Allocate separate stack arrays `k byte[32]; n byte[12]`, copy both ranges in loops, and pass `k[..]`, `n[..]`.
- **Candidate resolution:** Either accept provably constant-disjoint sub-slices `[a..b]` vs `[c..d]` with `b <= c` in `safety_alias`, or introduce read-only `const []T` slice views so read-only key/nonce parameters do not claim exclusive mutability.

### `F02` — Fresh-Owner Field & Index Projection (`E131`, `FIXED in v0.7.3` for fresh scalar/optional/index projections)

- **Observed during:** M3b-3 discarded-owner rollout (`v0.7.2`) and `bench/safety_report.py` regression fixtures (`_ = Handle{1}.n`, `_ = make_buf().len`, `make().item != none`, `mk_vec()[i]`).
- **Resolution (`v0.7.3`, M3b-4 + M3b-5):** Fresh owning scalar/optional-scalar field projections and fresh `Vec`/`Buf` scalar index reads now preserve the copied value and automatically destroy the temporary owner across all 6 backends (`99/99` & `105/105` allocations freed), while borrowed/owner/unknown-factory projections retain conservative `E131` leak warnings.

### `F03` — Top-Level `str` Constants Rejected (`E124`, `OPEN — Wave 8D+`)

- **Observed during:** Authoring `bench/agent_cost/tasks/03_csv_sum/prog.qq`, `04_kv_json/prog.qq`, and `06_cli_filter/prog.qq` (as well as protocol fixtures across `std/`).
- **Natural first attempt (`14` `o200k` / `14` `cl100k`):** `DATA = "a,b,c\n"` followed by `f() uint: DATA.len`.
- **Live diagnostic (`v0.7.2`):** `error[E124]: cannot evaluate const 'DATA'` (followed by cascading `E116` errors at every reference site where `DATA` falls back to `uint`).
- **Required workaround (`18` `o200k` / `18` `cl100k`, `+4` tokens):** Replace top-level string constants with zero-arg functions (`_data() str: "a,b,c\n"`).
- **Candidate resolution:** Support compile-time immutable `str` constants in `.rodata` (parallel to `const K byte[_] = [...]`) so `DATA = "..."` and `const MAGIC str = "..."` work on the first attempt.

### `F04` — Optional `opt == none` Equality (`FIXED in v0.7.3`)

- **Observed during:** Authoring `bench/agent_cost/tasks/07_ringbuf/prog.qq` (`test "ringbuf": assert(r.pop() == none)`).
- **Resolution (`v0.7.3`):** `?T == none`, `none == ?T`, `?T != none`, and `none != ?T` now lower directly to outer-tag presence checks with single evaluation and automatic cleanup of temporary owning optionals across Stage 0, Selfhost, and all 6 backends (`interp`, `c11`/`native`, `aarch64`, `x86_64`, `wasm32`).

### `F05` — Narrowing Casts on Range-Bounded Typed Expressions (`E116`, `OPEN — Wave 8D+`)

- **Observed during:** Byte-manipulation loops across `std/sha3.qq`, `std/aead.qq`, `std/json.qq`, and `bench/agent_cost/tasks/05_crc32/prog.qq`.
- **Natural first attempt (`16` `o200k` / `16` `cl100k`):** `buf[i] = (i * 37 + 17) & 255` (value is provably in `0..=255` via bitmask `& 255`, yet typed as `uint`).
- **Live diagnostic (`v0.7.2`):** `error[E116]: type mismatch: expected 'byte', got 'uint'`.
- **Required workaround (`19` `o200k` / `19` `cl100k`, `+3` tokens):** `buf[i] = ((i * 37 + 17) & 255) as byte`.
- **Candidate resolution:** Keep explicit casts for arbitrary narrowing (preventing silent truncation bugs), while optionally evaluating `tnum`-proved range narrowing (`x & 0xff -> byte`, `x & 0xffff -> half`) only if parity across Stage 0 and selfhost stays simple.

### `F06` — Inline `: a; b` and `: { ... }` Transfer Habits (`E017`, Rule Intentional)

- **Observed during:** Cross-language agent authoring (`bench/agent_cost/tasks/04_kv_json/prog.qq`, `07_ringbuf/prog.qq`, and `ai.txt` draft): agents habitually write `if cond: { a; b }`, `f() uint: a = 1; a + 2`, or indented `catch:\n full:\n ...`.
- **Live diagnostic (`v0.7.2`):** `: a; b` produces a clean targeted `E017: use '{ ... }' for multiple statements after ':'`, whereas `if cond: { ... }` and `catch:` emit cascading `expected expression` parse errors (`E100`).
- **Required pattern:** Use `{ a; b }` WITHOUT a preceding `:` for inline blocks (`if cond { a; b }`), and braced `catch { tag: expr }` for error handlers.
- **Candidate resolution:** Keep `{ ... }` without `:` as canonical syntax, and add a targeted single diagnostic when `:` is immediately followed by `{` or when `catch` is followed by `:` to prevent cascading `E100` noise.

### `F07` — 500-Line Per-File Cap Pressure (`POLICY — Ongoing`)

- **Observed during:** Scaling `selfhost/src/` (`137` files, `48,072` LOC) and `std/` (`38` modules, `12,539` LOC) under `CONTRIBUTING.md`'s strict `<= 500` LOC cap (`std/json.qq` 500L + `std/json_ext.qq` 348L; `std/regex.qq` 498L + `std/regex_ext.qq` 334L; `std/sort.qq` 500L; `selfhost/src/a64_opt.qq`..`a64_opt6.qq`; 12 `safety_*.qq` files).
- **Friction observed:** Keeping every file `<= 500` LOC dramatically improves agent retrieval precision (`qq s`, `qq x -b N`), but splitting one logical module into two files (`mod.qq` + `mod_ext.qq`) forces helper functions that were `_`-private to become public cross-file symbols and adds module prefixes (`re.Op`, `safety_util.*`).
- **Mitigation:** Split along cohesive phase boundaries early rather than at line 499; future package-internal visibility (distinct from `_` file-private) could preserve encapsulation across multi-file modules without loosening the 500-line readability cap.

## Resolved Friction Patterns (`FIXED in v0.6.x – v0.7.3`)

### `F08` — Root-File TCB Breakdown in `qq safety --json` & `qq serve` (`FIXED in v0.7.3`)

- **Before (`v0.7.2`):** Calling safe pure-interface helpers like `str.parse_u64`, `str.contains`, `json.obj_get`, or `bytes.crc32` loaded `std/` internal `trust` blocks (`44`–`67`), raising `qq safety --json`'s `unsafe_blocks` above `0` even when user code had zero `trust` and zero `uses mem`. Avoiding `std/` to satisfy a strict `0`-unsafe gate added `+718` `o200k_base` tokens across `bench/agent_cost/tasks/{03_csv_sum,04_kv_json,05_crc32,06_cli_filter}`.
- **Resolution:** Added backwards-compatible additive `root_unsafe_blocks` and `root_uses_mem` fields to `qq safety --json` (and `root_trust=` / `root_mem=` to text output, plus byte-identical `qq serve` support in `selfhost/src/safety_report.qq`, verified by `bench/safety_report.py`). Upgrading the 4 tasks to idiomatic `std/str`, `std/json`, and `std/bytes.crc32` reduced the 7-task `qq` total from `2,382` to `1,664` `o200k_base` tokens (`1,465` code-only, beating Go `1,785`, Rust `2,275`, and C `3,125`) with `root_unsafe_blocks: 0` and `root_uses_mem: 0` on all 7/7 tasks.

### `F09` — Automatic Deterministic Destruction (M3a + M3b-1/2/3, `FIXED in v0.6.7–v0.7.2`)

- **Before (`v0.6.x`):** Every heap-owning local (`str.Buf`, `Vec<T>`, `StrMap`, `Arena`, custom `T.close()`) required explicit `use x = ...` or `defer x.close()`, pending rvalue temporaries (`send(make_buffer(), read_header()?)`) leaked on later operand early exits, and discarded fresh owners (`_ = mk()`) leaked with `E131`.
- **Resolution:** Unified structural destruction (`v0.6.7`), automatic named/bind drops (`v0.7.0`, eliminating `99.7%` of explicit `use` across `std/` in `v0.7.1`), pending rvalue LIFO unwinds (`v0.7.1`), and immediate cleanup of discarded fresh owning expressions (`v0.7.2`) across all 6 backends.

### `F10` — Contextual Narrowing of Untyped Integer Constants (`FIXED in v0.6.6`)

- **Before (`v0.6.5`):** Unannotated constants like `MAX = 255` defaulted to `uint`, forcing `(MAX as byte)` across every smaller integer context (`+4` tokens per use; `-485` `o200k` tokens removed across `std/` in `v0.6.1`–`v0.6.6`).
- **Resolution:** Unannotated constants retain exact pre-normalization values and narrow contextually when mathematically in range (raising `E116` on out-of-range) and promote to `f32`/`f64` when exact, while explicitly typed `const K uint = 1` stays strict.

### `F11` — Field-Sensitive `E130` Sibling Borrows & Mutation Locations (`FIXED in v0.6.1 + v0.7.1`)

- **Before (`v0.6.0`):** Holding `s = state.source` while calling `state.errors.push(err)` triggered false-positive `E130` (forcing `+7` token `str.repeat` defensive copies), and real `E130` errors pointed only to the stale use without showing which earlier write invalidated the borrow.
- **Resolution:** Disjoint struct-field borrows landed in `v0.6.1`, and `E130` JSON diagnostics gained optional `"mutation": {"file", "line", "col"}` in `v0.7.1` across both compilers.

### `F12` — Contextual `req` / `ens` / `inv` Keywords (`FIXED in v0.6.4`)

- **Before (`v0.6.3`):** Reserving `req`, `ens`, and `inv` globally collided constantly with HTTP request parameters (`req *http.Req`), forcing awkward renames (`rq`, `r_req`) and wasted agent retries.
- **Resolution:** Made `req`, `ens`, and `inv` purely contextual in contract/loop-clause positions (`v0.6.4`). `with` remains reserved for scoped implicit field access (`with expr`).

### `F13` — Nested Generic `>>` Closing Without Spaces (`FIXED in v0.6.6`)

- **Before (`v0.6.5`):** Writing `Vec<Box<uint>>` or `x Box<Pair<uint, int>>=v` failed with `E011` because `>>` and `>>=` lexed as shift operators, forcing C++98-style `> >`.
- **Resolution:** Parser splits `TK_SHR`/`TK_GTEQ`/`TK_SHREQ` cleanly inside generic argument lists (`v0.6.6`).

### `F14` — Exhaustive `bool` Match, `else trap()` / `else { ... }`, & OR-Pattern Bindings (`FIXED in v0.6.5–v0.7.1`)

- **Before (`v0.6.4`):** Agents frequently hit three preventable first-attempt failures: needing a dead `_: 0` arm after `true:` + `false:` (`+4` tokens), not being able to write `x = opt else trap()` or `x = opt else { ... }` (`E018`), and not being able to bind variables in `E.a(x) | E.b(x):` OR-patterns.
- **Resolution:** Relaxed OR-pattern bindings (`v0.6.5`), value/terminating `else { ... }` blocks (`v0.6.6`), diverging `else trap()` and `assert(false)` (`v0.6.7`), and exhaustive `true`/`false` `match` (`v0.7.1`).
