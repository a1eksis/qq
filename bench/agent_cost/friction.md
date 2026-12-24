# qq agent friction

Inspired by ilo’s `JOURNEY.md`, the v0.7.4 survey covered 142 compiler files, 43 standard library modules and the [agent tasks](tasks/). Token costs refer to the cited revisions and use `o200k_base` and `cl100k_base` from `js-tiktoken 1.0.21`. A fix covers the recorded example. The linked fixtures show the limits in this checkout.

## JSON Lines pilot

The [source record](pilots/20261222_jsonl.jsonl) covers seven runs of the same [JSON Lines task](jsonl/task.txt). We replayed the six output cases with qq 0.8.11 at 35c7c98, Rust and Cargo 1.100.1, Go 1.22.2 and Python 3.12.3. Six runs passed. One qq run failed to compile on all three attempts.

Only the Rust runs also had to pass `cargo fmt --check`. In the repeat, the first submission passed all six output cases at 229 tokens. The second was the same program after `rustfmt`. It added 228 tokens, bringing the recorded total to 457 in both tokenisers.

| Pilot | Source attempts | Outcome | Source tokens (o200k / cl100k) |
| --- | ---: | --- | ---: |
| Preserved qq | 3 | 6/6 verified | 486 / 486 |
| Fresh qq, first run | 3 | No compilable submission | 506 / 506 |
| Fresh qq, repeat | 3 | 6/6 verified on attempt 3 | 587 / 587 |
| Rust, first run | 1 | 6/6 verified | 226 / 227 |
| Rust, repeat | 2 | 6/6 on attempt 1, formatting on attempt 2 | 457 / 457 |
| Go | 1 | 6/6 verified | 200 / 199 |
| Python | 1 | 6/6 verified | 90 / 90 |

A third Rust submission cost another 229 tokens. The scorer lists it separately under `post_verification_attempts`. These counts cover source only. We don't have the full transcripts or pilot identities, so we can't verify how much the interactions cost or whether the runs were independent.

## Fresh-context pilot

The [record](pilots/20261222_jsonl_blind_fresh.jsonl) identifies four language-specific runs on one JSON Lines task. Each saved prompt instructed its recipient not to inspect checkout implementations or earlier pilot records. The prompts and source submissions are preserved. Platform session identifiers and complete tool transcripts are absent, so the record cannot independently establish that the contexts were blind to one another.

The recorded pilot environment used qq 0.8.11 at 35c7c98, Rust and Cargo 1.100.1, Go 1.22.2 and Python 3.12.3. qq used `--release -O3`, Rust used `--release --offline`, Go used `go build` and Python used `python3 -B`. The first qq source failed with E112 and E116. Its one repair passed all six cases. The other three first submissions passed all six cases. Run `python3 bench/agent_cost/jsonl/replay_record.py --fresh` to check the four submissions and the qq repair.

With qq 0.8.13 and 0.8.16, the same first attempt gets one error, E116. It explains why `else` can’t handle a failed `fs.read_buf` call. The repair still passes all six cases. The input column still counts the feedback saved with the 0.8.11 run.

| Language | Source attempts through first pass | Verified cases | Source tokens (o200k / cl100k) | Recorded-input and source tokens (o200k / cl100k) |
| --- | ---: | ---: | ---: | ---: |
| qq | 2 | 6/6 | 529 / 529 | 926 / 926 |
| Rust | 1 | 6/6 | 871 / 865 | 1,144 / 1,138 |
| Go | 1 | 6/6 | 248 / 243 | 519 / 514 |
| Python | 1 | 6/6 | 95 / 95 | 361 / 361 |

The six cases miss some valid inputs. For `{"ok":true,"cost":7,"COST":13}`, the fresh Go program prints `13 1` instead of `7 1` because the decoder matches struct fields without regard to case. Both Python submissions rejected an unrelated 4,301-digit integer with Python 3.12’s default limit. The first Rust program in the earlier pilot rejected `1e400` in an unrelated field. These extra checks are outside the scores above.

Source counts include all submitted attempts through acceptance and the Rust Cargo.toml included with its source. They exclude generated files such as Cargo.lock. Recorded-input totals add the saved prompt and repair-feedback strings. The saved checkout paths use the neutral `<workspace>` placeholder. They exclude system context, tool calls and any interaction text that was not saved in the record. Prompt wrappers vary by language, so recorded-input totals describe only the saved strings and are not a controlled prompt-cost comparison. Token counts use js-tiktoken 1.0.21 with resolved entrypoint SHA-256 `9ca95aad3c36db42d478b237d70a49a2b8693785a050d00407d3d586fde7c7a8`. The Rust submission uses a hand-written parser without crates. qq uses `std.json`, while Go and Python use their standard JSON libraries. The source-token result is therefore specific to these implementations and this task. One task and one submission per language do not establish a general language advantage.

## Priorities for new reports

- **P0 · Ownership after a refactor.** Compare a [direct call and a local callback](../cases/callbacks.py) or an [inline loop and an extracted helper](../cases/iteration.py). Record the last valid use and the first invalidating operation.
- **P0 · Borrowed owners.** Compare [reading an optional through `const *?T`](../cases/transfer.py) with moving its payload. For [lock guards](../cases/parallel.py), distinguish immediate scalar access from saving a pointer.
- **P1 · Edit and retry.** Compare a [cached answer](../query_session.py) with a fresh process after the same edit. Record the [proposed byte edits](../fix_edits.py), recheck result and [affected tests](../affected.py). [Score each attempt](../README.md#source-cost-per-verified-solution) with its actual input to include diagnostic feedback in retry costs.

## Summary Matrix

| ID | Friction Pattern | Diagnostic | Status | Per-Site Workaround Cost (`o200k` / `cl100k`) | Retry Cost Impact |
| --- | --- | --- | --- | ---: | --- |
| `F01` | Disjoint mutable sub-slices of one array/buffer in a single call (`aead.seal(ss[0..32], ss[32..44], ...)`) | `E132` | `FIXED in v0.7.4` (constant-disjoint local-array/same-descriptor ranges, extended to shared local split points) | `+31` / `+31` tok | Eliminated for constant-bound disjoint slices |
| `F02` | Fresh-owner scalar/optional field & `Vec`/`Buf` index projection (`_ = mk().n`, `mk().item != none`, `mk_vec()[i]`) | `E131` | `FIXED in v0.7.3` (M3b-4/5). Borrowed/owner projections remain `E131`. | `+3` / `+3` tok | Eliminated for fresh scalar/optional/index projections |
| `F03` | Top-level `str` constants (`DATA = "..."`) rejected as non-const | `E124` | `FIXED in v0.7.4` (`.rodata` `str` consts, `.len`, defaults, `match`) | `+4` / `+4` tok | Eliminated across all 6 backends (`-10` `o200k` tok in `bench/agent_cost`) |
| `F04` | Optional equality `opt == none` / `none == opt` fails late in C11 emit | C11 emit | `FIXED in v0.7.3` (both orders + nested `?T` + owning temp drop) | `+2` / `+2` tok | Eliminated across all 6 backends |
| `F05` | Narrowing casts on bounded integer results (`&`, `>>`, `%`) | `E116` | `FIXED in v0.7.4` | `+3` / `+3` tok | Eliminated for proven final masks, unsigned shifts & remainders |
| `F06` | Inline `: a; b` and braced `: { ... }` | `E017` / `E100` | Optional colon on statement blocks where unambiguous | Unmeasured | Check the remaining repair cases |
| `F07` | Splitting a module at the 500-line cap | Policy | Keep helpers inside the package where possible | Unmeasured | Check visibility and inferred effects after extraction |
| `F08` | `qq safety --json` aggregates transitive `std/` `trust` into user `unsafe_blocks` | `qq safety` | `FIXED in v0.7.3` | `+80..250` tok/task if avoiding `std/` | Eliminated (`-718` `o200k` tok across 4 tasks via `root_unsafe_blocks`/`root_uses_mem`) |
| `F09` | Explicit `use` boilerplate & rvalue/discard owner leaks (M3b-1/2/3) | `E131` / leak | `FIXED in v0.7.0–v0.7.2` | `+1` / `+1` tok (+ temp vars) | Eliminated (`-99.7%` explicit `use` in `std/`) |
| `F10` | Untyped integer constant narrowing (`MAX = 255` used as `byte`/`word`/`f64`) | `E116` | `FIXED in v0.6.6` | `+4` / `+4` tok | Eliminated (`-485` `o200k` tok in `std/` sweep) |
| `F11` | Sibling-field borrows and invalidation locations | `E130` | Fixed for proven disjoint fields | `+7` / `+7` tok (clone workaround) | Inspect `binding` and `mutation` when available |
| `F12` | Contextual contract keywords colliding with `req`/`ens`/`inv` identifiers | `E011` / `E012` | `FIXED in v0.6.4` | `+1` / `+1` tok | Eliminated across `std/http`, `std/h2`, `selfhost/` |
| `F13` | Nested generic `>>` / `>>=` lexing as shift operators | `E011` | `FIXED in v0.6.6` | `+1` / `+1` tok | Eliminated (`Box<Pair<uint, int>>` works bare) |
| `F14` | Exhaustive `bool` match, `else trap()`/`else { ... }`, and OR-pattern binds | `E107` / `E018` | `FIXED in v0.6.5–v0.7.1` | `+4` / `+4` tok | Eliminated (dead `_:` arms no longer needed) |
| `F-094` | Nested empty braced error handler (`!tag {}`) inside an outer handler block | `E108` / `E116` -> `E010` | `FIXED in 104d0a7` (after `711dff2`) | Unmeasured | Single actionable `E010` guiding to `!tag: { ... }` |
| `F-098` | Cursor view borrows lost across `as str` casts and user-defined cursor helpers | `E130` | `FIXED in 84a20ad` | Manual `(off, len)` slicing | Eliminated for `bytes.Reader.take() as str`, `take_str()` and user cursors |
| `F-099` | Missing zero-`mem` LE buffer packers, `Reader.take_str`, zero-`mem` raw SHA-256 and slice `.at(i)` hint | `E105` / `E109` | `FIXED in 84a20ad` (hint in `0c10f12`, SHA-NI in `5e51491`) | Manual LE loops & raw-pointer `mem` | Eliminated via `bytes.push_u*_le`, `take_str`, `crypto.sha256_bytes`/`sha256_into`/`finish_bytes` and `E109` hint |

## Recently Resolved Findings (`post-v0.8.17`)

### `F-094` - Nested Empty Braced Error Handler Diagnostics (`E010`, `FIXED in 104d0a7`)

- **Observed during:** Blind trial `T12` (`eventgate`), where writing `_ = _noop() !net {}` inside an outer `!limit { ... }` block misparsed `net {}` as a struct literal (`E108` + `E116`).
- **Resolution (`711dff2`, `104d0a7`):** Both parsers now emit a single `E010` pointing at the nested empty braced handler outside call arguments and telling callers to write `!tag: { ... }`, verified in `bench/explain.py`.

### `F-098` - Cursor View Survival Across Casts and User Cursors (`E130`, `FIXED in 84a20ad`)

- **Observed during:** Blind trial `T13` (`snapdiff`), where `pstr = r.take(4)? as str` followed by `r.u64_le()?` and user-written `StrReader.take_str()` cursors triggered false `E130` invalidations.
- **Resolution (`84a20ad`):** Both safety checkers now preserve cursor view provenance across `as str` casts and scalar-only user cursor helpers, and `std/bytes.Reader.take_str(n)` returns a `str` directly. Verified in `tests/qq/cursor_borrow_dx.qq` and `bench/cases/borrow_gaps.py`.

### `F-099` - Zero-`mem` Binary/SHA-256 Helpers and Slice `.at(i)` Guidance (`E105` / `E109`, `FIXED in 84a20ad`)

- **Observed during:** Blind trial `T13` (`snapdiff`), where agents burned turns hand-rolling LE encoders, discovering raw `crypto.sha256` required `uses mem`, and hitting bare `E109` on `const []Buf` `.at(i)`.
- **Resolution (`0c10f12`, `84a20ad`, `5e51491`):** Added `bytes.push_u{16,32,64}_le` and `push_u64_be` on `*str.Buf`, `bytes.Reader.take_str`, zero-`mem` `crypto.sha256_bytes`, `crypto.sha256_into` and `Sha256.finish_bytes`, an actionable `E109` slice `.at(i)` hint (`&xs[i]` / `iter.refs`), and CPUID-guarded x86-64 SHA-NI across C11 and direct x86-64 backends. Verified in `tests/qq/cursor_borrow_dx.qq`.

## Recently Resolved & Open Friction Patterns (`v0.7.3 – v0.7.4`)

### `F01` — Disjoint Mutable Sub-Slices of One Buffer in a Single Call (`E132`, `FIXED in v0.7.4` for proven constant ranges)

- **Observed during:** Pure-`qq` cryptography (`std/aead.qq`, `std/x25519.qq`, `std/pq.qq`) and packet slicing where key, nonce, and output slices come from non-overlapping sub-ranges of a single `byte[64]` shared-secret buffer.
- **Natural first attempt (`29` `o200k` / `30` `cl100k`):** `aead.seal(ss[0..32], ss[32..44], aad[..], pt[..], ct[..], tag[..])?`
- **Resolution (`v0.7.4`):** Both compilers now prove constant-range disjointness (`b <= c`) on direct literal/uint-const/omitted slices of the same local scalar array (or same `bytes`/`[]T` descriptor in a two-arg call) passed to a non-retaining function, while tightening implicit whole-array slice coercions and overlapping parameter slices (`5,400/5,400` sweep, `53/53` strict matrix cases in `bench/cases/slices.py`). Dynamically computed boundaries were outside this proof.
- **Shared split points.** `write(a[..mid],a[mid..])` can also use named views when the same local `uint` split and backing storage stay stable. Use scalar elements and a direct call that retains no inputs. Methods on an independent local record with only scalar fields can qualify too. Bounds checks still run. See `slice_split_at_local` and `slice_dynamic_oob` in the [split cases](../cases/splits.py).

### `F02` — Fresh-Owner Field & Index Projection (`E131`, `FIXED in v0.7.3` for fresh scalar/optional/index projections)

- **Observed during:** M3b-3 discarded-owner rollout (`v0.7.2`) and `bench/safety_report.py` regression fixtures (`_ = Handle{1}.n`, `_ = make_buf().len`, `make().item != none`, `mk_vec()[i]`).
- **Resolution (`v0.7.3` + `v0.7.4`):** Fresh owning scalar/optional-scalar field projections, fresh `Vec`/`Buf` scalar index/`.len`/`.cap` reads, and fresh temporary record constructors now preserve the copied value and automatically destroy the temporary owner across all 6 backends, while borrowed/owner/unknown-factory projections retain conservative `E131` leak warnings.

### `F03` — Top-Level `str` Constants (`E124`, `FIXED in v0.7.4`)

- **Observed during:** Authoring `bench/agent_cost/tasks/03_csv_sum/prog.qq`, `04_kv_json/prog.qq`, and `06_cli_filter/prog.qq` (as well as protocol fixtures across `std/`).
- **Resolution (`v0.7.4`):** Immutable top-level `str` constants (`DATA = "..."`, `const MAGIC str = "QQ\0v7"`, aliases, forward refs, `DATA.len` in const expressions/array lengths, default params, and `match` patterns including `|` OR arms) now lower cleanly into `.rodata` across Stage 0, Selfhost, and all 6 backends (`tests/qq/reflection.qq`, `bench/cases/reflection.py`), removing the `_data() str:` function workarounds from `03_csv_sum`, `04_kv_json`, and `06_cli_filter`.

### `F04` — Optional `opt == none` Equality (`FIXED in v0.7.3`)

- **Observed during:** Authoring `bench/agent_cost/tasks/07_ringbuf/prog.qq` (`test "ringbuf": assert(r.pop() == none)`).
- **Resolution (`v0.7.3`):** `?T == none`, `none == ?T`, `?T != none`, and `none != ?T` now lower directly to outer-tag presence checks with single evaluation and automatic cleanup of temporary owning optionals across Stage 0, Selfhost, and all 6 backends (`interp`, `c11`/`native`, `aarch64`, `x86_64`, `wasm32`).

### `F05` — Bounded Integer Results (`E116`, `FIXED in v0.7.4`)

The CRC32 task stores `buf[i] = (i * 37 + 17) & 255`. This takes 16 tokens with both `o200k_base` and `cl100k_base`. Version 0.7.3 required `buf[i] = ((i * 37 + 17) & 255) as byte`, which took 19 tokens. The updated task takes 85 tokens without its test and 108 including the test on both tokenizers. It prints `1331417882`.

Both checkers accept a final mask when the result fits, including signed inputs. For `x uint`, `x >> 56` and `x % 256` fit in a byte. `(x & 255) + 1` can exceed 255.

In this checkout, the [range cases](../cases/constants.py) contrast `dx int=x-320` inside `for x..640` with the same assignment under an unknown `uint` bound. Only the proven offset fits implicitly. The index and an untyped subtraction stay unsigned.

### `F06` — Inline `: a; b` and `: { ... }` Transfer Habits (`E017`, Rule Intentional)

- **Observed during:** Cross-language agent authoring (`bench/agent_cost/tasks/04_kv_json/prog.qq`, `07_ringbuf/prog.qq`, and `ai.txt` draft): agents habitually write `if cond: { a; b }`, `f() uint: a = 1; a + 2`, or indented `catch:\n full:\n ...`.
- `qq fmt` normalizes `if ready: { start(); update() }` to `if ready {start();update()}`. In a chain use plain braces when a branch could also construct a record. `: a; b` still needs braces. Use `catch { tag: expr }` for an error handler.
- For `f() uint: a=1; a+2`, both compilers now report one `E017` on the semicolon. They resume at the next declaration. The [diagnostic fixture](../explain.py) checks two consecutive malformed functions. The recorded 434 to 128 bytes with `qq check --json p.qq` measure compiler output for this example only. Repair cost still requires a trial.
- Preview `E017` edits with `qq c --fix --dry-run --json`. `--fix --atomic` rechecks before writing. The [repair cases](../fix_edits.py) cover typed locals, formatted strings and ambiguous record literals that must stay untouched.

### `F07` — 500-Line Per-File Cap Pressure (`POLICY — Ongoing`)

- **At the time**, `selfhost/src/` had `137` files (`48,072` LOC) and `std/` had `38` modules (`12,539` LOC). `CONTRIBUTING.md` sets a strict `<= 500` LOC cap per file. The files included `std/json.qq` 500L + `std/json_ext.qq` 348L, `std/regex.qq` 498L + `std/regex_ext.qq` 334L, `std/sort.qq` 500L, `selfhost/src/a64_opt.qq`..`a64_opt6.qq`, and 12 `safety_*.qq` files.
- **Visibility after a split.** A leading `_` limits a helper to its file. The [package cases](../cases/modules.py) show how `pkg` keeps a helper callable by siblings while direct external use gives `E113`. Public callers still declare inherited effects.

## Resolved Friction Patterns (`FIXED in v0.6.x – v0.7.3`)

### `F08` — Root-File TCB Breakdown in `qq safety --json` & `qq serve` (`FIXED in v0.7.3`)

- **Before (`v0.7.2`):** Calling safe pure-interface helpers like `str.parse_u64`, `str.contains`, `json.obj_get`, or `bytes.crc32` loaded `std/` internal `trust` blocks (`44`–`67`), raising `qq safety --json`'s `unsafe_blocks` above `0` even when user code had zero `trust` and zero `uses mem`. Avoiding `std/` to satisfy a strict `0`-unsafe gate added `+718` `o200k_base` tokens across `bench/agent_cost/tasks/{03_csv_sum,04_kv_json,05_crc32,06_cli_filter}`.
- **Resolution:** Added backwards-compatible additive `root_unsafe_blocks` and `root_uses_mem` fields to `qq safety --json` (and `root_trust=` / `root_mem=` to text output, plus byte-identical `qq serve` support in `selfhost/src/safety_report.qq`, verified by `bench/safety_report.py`). Upgrading the 4 tasks to idiomatic `std/str`, `std/json`, and `std/bytes.crc32` reduced the 7-task `qq` total from `2,382` to `1,664` `o200k_base` tokens (`1,465` code-only, beating Go `1,785`, Rust `2,275`, and C `3,125`) with `root_unsafe_blocks: 0` and `root_uses_mem: 0` on all 7/7 tasks.

### `F09` — Automatic Deterministic Destruction (M3a + M3b-1/2/3, `FIXED in v0.6.7–v0.7.2`)

- **Before (`v0.6.x`):** Every heap-owning local (`str.Buf`, `Vec<T>`, `StrMap`, `Arena`, custom `T.close()`) required explicit `use x = ...` or `defer x.close()`, pending rvalue temporaries (`send(make_buffer(), read_header()?)`) leaked on later operand early exits, and discarded fresh owners (`_ = mk()`) leaked with `E131`.
- **Resolution:** Unified structural destruction (`v0.6.7`), automatic named/bind drops (`v0.7.0`, eliminating `99.7%` of explicit `use` across `std/` in `v0.7.1`), pending rvalue LIFO unwinds (`v0.7.1`), and immediate cleanup of discarded fresh owning expressions (`v0.7.2`) across all 6 backends.
- **Field replacement.** A direct write `p.item=make()` evaluates the replacement before dropping the old field. An already closed field skips that drop. A conditional close uses a flag only when needed. This applies to direct fields of initialized, automatically managed structural owners. A later whole-record move or exit while the owner is only partly live still gives `E123`. See `bench/cases/destruction.py`.

### `F10` — Contextual Narrowing of Untyped Integer Constants (`FIXED in v0.6.6`)

- **Before (`v0.6.5`),** unannotated constants like `MAX = 255` defaulted to `uint`, forcing `(MAX as byte)` across every smaller integer context (`+4` tokens per use). The net change was `-485` `o200k` tokens across `std/` in `v0.6.1`–`v0.6.6`.
- **Resolution:** Unannotated constants retain exact pre-normalization values and narrow contextually when mathematically in range (raising `E116` on out-of-range) and promote to `f32`/`f64` when exact, while explicitly typed `const K uint = 1` stays strict.

### `F11` — Field-Sensitive `E130` Sibling Borrows & Mutation Locations (`FIXED in v0.6.1 + v0.7.1`)

- **Before (`v0.6.0`):** Holding `s = state.source` while calling `state.errors.push(err)` triggered false-positive `E130` (forcing `+7` token `str.repeat` defensive copies), and real `E130` errors pointed only to the stale use without showing which earlier write invalidated the borrow.
- **Resolution.** The original sibling-field case was fixed in v0.6.1. `E130` gained an optional `mutation` location in v0.7.1. When available, `binding` identifies the view declaration. See `iteration_forward_chain` in the [loop cases](../cases/iteration.py) for repeated writes to one independent field.

### `F12` — Contextual `req` / `ens` / `inv` Keywords (`FIXED in v0.6.4`)

- **Before (`v0.6.3`):** Reserving `req`, `ens`, and `inv` globally collided constantly with HTTP request parameters (`req *http.Req`), forcing awkward renames (`rq`, `r_req`) and wasted agent retries.
- **Resolution:** Made `req`, `ens`, and `inv` purely contextual in contract/loop-clause positions (`v0.6.4`). `use` and `with` are now contextual too. See [keyword rules](../../STABILITY.md#reserved-vs-contextual-keywords-stable-v07).

### `F13` — Nested Generic `>>` Closing Without Spaces (`FIXED in v0.6.6`)

- **Before (`v0.6.5`):** Writing `Vec<Box<uint>>` or `x Box<Pair<uint, int>>=v` failed with `E011` because `>>` and `>>=` lexed as shift operators, forcing C++98-style `> >`.
- **Resolution:** Parser splits `TK_SHR`/`TK_GTEQ`/`TK_SHREQ` cleanly inside generic argument lists (`v0.6.6`).

### `F14` — Exhaustive `bool` Match, `else trap()` / `else { ... }`, & OR-Pattern Bindings (`FIXED in v0.6.5–v0.7.1`)

- **Before (`v0.6.4`):** Agents frequently hit three preventable first-attempt failures: needing a dead `_: 0` arm after `true:` + `false:` (`+4` tokens), not being able to write `x = opt else trap()` or `x = opt else { ... }` (`E018`), and not being able to bind variables in `E.a(x) | E.b(x):` OR-patterns.
- **Resolution:** Relaxed OR-pattern bindings (`v0.6.5`), value/terminating `else { ... }` blocks (`v0.6.6`), diverging `else trap()` and `assert(false)` (`v0.6.7`), and exhaustive `true`/`false` `match` (`v0.7.1`).
