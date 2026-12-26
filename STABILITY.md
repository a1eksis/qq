# `qq` Stability & Machine-Interface Contract

This document defines the stability tiers, machine-readable JSON schemas, persistent query protocol, exit codes, diagnostic code registry, keyword rules, reproducibility guarantees, and evolution policy for `qq v0.7.2+`. Pin `bin/qq` (or Stage 0 `qqc`) and `std/` to the exact same repository revision. Check the active compiler version with `qq --version`.

## Stability Tiers

| Tier | Meaning | Change Policy |
| --- | --- | --- |
| `Stable v0.7+` | Machine interfaces and core guarantees relied on by coding agents, CI harnesses, and editors across `0.7.x` and subsequent `0.x` releases. | Changes within each `0.x` minor line must be additive. Breaking changes require a minor version bump (`0.x+1.0`), a migration note, and updated protocol tests in `bench/`. |
| `Evolving` | Functional interfaces whose core shape works today but may gain new variants, flags, or refinements before `1.0`. | These interfaces may change between minor `0.x` releases with changelog notes. Consumers should ignore unknown fields and match on documented keys only. |
| `Experimental` | Early-stage features, backend-specific options, or human-facing text formatting not yet frozen as a wire contract. | Subject to change in any pre-1.0 release without deprecation windows. |

### Surface Classification Matrix

| Surface | Tier | Verification Harness |
| --- | --- | --- |
| CLI exit-code contract (`0`, `1`, `2` + `E001`) | `Stable v0.7+` | `bench/fix_edits.py`, `bench/safety_report.py` |
| CLI presets (`c`, `t`, `d`, `s`, `m`, `x`, `v`) | `Stable v0.7+` | `bench/repro_check.py` |
| `qq c --json` / `qqc check --json` & `--fix --dry-run --json` edit contract | `Stable v0.7+` | `bench/fix_edits.py`, `bench/repro_check.py` |
| `qq safety --json`, `qq cost --json`, `qq impact --json` | `Stable v0.7+` | `bench/safety_report.py`, `bench/query_session.py` |
| `qq safety --tests --json` and the optional `native_link` field | `Evolving` | `bench/test_pkg_link.py` |
| `qq ownership NAME [--full] --json` and `ownership NAME [--full]` in `qq serve` | `Evolving` | `bench/query_session.py` |
| `qq find --json` and `find TERMS...` in `qq serve` | `Evolving` | `bench/find.py`, `bench/cli_resources.py` |
| `qq sigs --json`, `qq map --json`, `qq verify --json`, `qq test --json` | `Stable v0.7+` | `bench/query_session.py`, `bench/repro_check.py` |
| `qq verify --root-only [--json]` report scope | `Evolving` | `bench/test_verify_root_report.py` |
| `qq bench --json` timing fields and `"p95_method":"nearest_rank"` | `Evolving` | `bench/test_cli_bench.py` |
| Root-scoped `qq lint [--fix] [--json]` diagnostics `E131`, `L001` to `L003` and whitespace repair | `Evolving` | `bench/test_cli_lint.py` |
| `qq doctor --json` host-tool status and feature report | `Evolving` | `bench/test_doctor.py` |
| `qq doc --compact [--all] <mod...>` and batch `qq doc [--compact] std/<mod>.<symbol> ...` | `Evolving` | `bench/test_introspection.py` |
| `qq refactor ... --json` checked edit preview and write result | `Evolving` | `bench/cli_resources.py`, `bench/lsp_session.py` |
| `qq serve` line-delimited JSON protocol (`c`, `s`, `x`, `safety`, `cost`, `refs`, `impact`) | `Stable v0.7+` | `bench/query_session.py`, `bench/safety_report.py` |
| Diagnostic code permanence (`E001..E020`, `E100..E136`) | `Stable v0.7+` | `bench/safety_matrix.py`, `bench/fix_edits.py`, `bench/test_dx_private_fields.py` |
| Reserved vs contextual keyword split & core language semantics | `Stable v0.7+` | `cargo test`, `bench/safety_matrix.py` |
| Reproducible build guarantees | `Stable v0.7+` | `bench/repro_check.py --strict` |
| `qq init`, `qq add`, `qq sync`, `qq list`, `qq info` and `qq pkg-verify --json` with dependency capability policy | `Evolving` | `bench/cli_resources.py`, `bench/test_pkg_unsafe_policy.py` |
| `[workspace]` and `[link]` manifest sections | `Evolving` | `bench/test_pkg_workspace.py`, `bench/test_pkg_link.py` |
| `qq test --workspace` root and member test discovery | `Evolving` | `bench/test_pkg_workspace.py` |
| `qq update --json`, `qq update --check --json` | `Evolving` | `bench/test_install.py` |
| `qqc check --jsonl` legacy stream & compiler-specific diagnostic `fix`/`level` fields | `Evolving` | `bench/fix_edits.py` |
| `qq lsp`, module and single-symbol `qq doc`, `qq audit --json`, `qq sym --json`, human text layouts | `Evolving` | `bench/lsp_session.py`, `bench/test_doc_html.py`, `bench/repro_check.py` |
| Incremental LSP document sync, inlay hints, and workspace symbols | `Evolving` | `bench/test_lsp_incremental.py`, `bench/lsp_session.py` |
| Implicit cleanup effect checking | `Evolving` | `bench/test_scfg_drop_effects.py`, `bench/safety_matrix.py` |
| `-g` / `--debug` output and trap frames | `Evolving` | `bench/test_debuginfo.py`, `bench/test_a64_traps.py`, `bench/test_c11_traps.py` |
| `x86_64-windows` execution, `aarch64-raw`/`x86_64-raw`, SMT `.smt2` export format | `Experimental` | `bench/x64_runtime.py`, `bench/validate_bins.py` |

## Standard Library Module Status

Each public module in `std/` has an API stability tier. These tiers describe API stability, not implementation-audit completion. Passing an implementation audit does not freeze an API. Files whose names start with `_` are internal.

| Tier | Modules | Verification baseline |
| --- | --- | --- |
| `Stable v0.7+` | `bytes`, `cell`, `errors`, `io`, `iter`, `map`, `mem`, `os`, `path`, `str`, `str_float`, `str_hex`, `str_int`, `str_scan`, `vec` | Cross-backend strict-borrow tests and the core `std` checks |
| `Evolving` | `async`, `box`, `channel`, `collections`, `context`, `map_hash`, `map_iter`, `owned_map`, `owned_set`, `par`, `sort`, `sort_radix`, `sync`, `sync_pool` | Ownership checks, [shared-channel coverage](tests/qq/shared_chan.qq) and [threaded stress tests](bench/torture_tsan.py) |
| `Evolving` | `bufio`, `cli`, `fs`, `fs_at`, `fs_ops`, `fs_walk`, `glob`, `kv`, `mock`, `net`, `signal`, `time` | I/O limits, [signal handling](bench/test_signal.py), [filesystem traversal](bench/test_fs_traversal.py) and [recovery tests](bench/test_kv_recovery.py) |
| `Evolving` | `aead`, `crypto`, `decimal`, `ed25519`, `pq`, `rand`, `sha3`, `sha512`, `uuid`, `x25519` | Test vectors, input bounds and error handling |
| `Evolving` | `csv`, `encoding`, `gzip`, `gzip_enc`, `gzip_tables`, `html`, `html_scan`, `json`, `json_builder`, `json_ext`, `png`, `regex`, `regex_ext`, `regex_glob`, `serde`, `tar`, `template`, `template_compile`, `template_html`, `toml`, `toml_idx`, `toml_scalar`, `unicode`, `xml`, `xml_decl`, `xml_name`, `yaml`, `yaml_idx`, `zip` | Resource limits, malformed inputs, [streaming gzip checks](bench/apps/gzip/test_cli.py) and [bounded parser fuzzing](bench/fuzz_tier3_parsers.py) |
| `Evolving` | `cookies`, `dns`, `dns_name`, `h2`, `h2_hdr`, `hpack`, `http`, `http_frame`, `http_host`, `http_tls`, `http_wire`, `multipart`, `tls`, `tls13`, `tls_hs`, `tls_net`, `url`, `ws`, `ws_wire` | Framing, resource limits, [TLS WebPKI validation](bench/test_tls_webpki.py) and [protocol fuzzing](bench/fuzz_wave2b_proto.py) |
| `Evolving` | `log`, `math`, `math3d`, `math_f32`, `stats`, `testing` | Cross-backend tests and boundary values |
| `Evolving` | `gfx`, `ui`, `web`, `webaudio`, `webaudio_abi`, `webgl`, `webgl_abi`, `webgl_const`, `window` | Headless rendering and [browser tests](bench/web_features.py) |
| `Evolving` | `metal`, `window_macos` | Native resource lifetimes, window teardown and buffer growth limits |

[`std/context`](std/context.qq) shares cancellation state across `Context.clone()` and worker threads. `with_cancel` adds a cancellation scope. A child observes cancellation of its parent. Cancelling the child leaves its parent and siblings alone. `wait_cancelled()` only waits for cancellation. Use `done()` or `err()` to include deadline expiry.

[`std/par`](std/par.qq) provides reference-counted `Shared<T>` and lock-protected `SharedLock<T>` handles. Workers can share a bounded `sync.Chan<T>` through `Shared<T>`.

[`std/signal`](std/signal.qq) supports `SIGINT`, `SIGTERM` and `SIGHUP` in POSIX C11, CGen and direct Linux executables. C11 and CGen map Windows console events to `SIGINT` or `SIGTERM`, though those events cannot wake a blocking `accept`. The interpreter accepts installation but does not report OS signals. C11 and CGen library outputs decline process-global handlers.

[`std/log`](std/log.qq) stores its global minimum level in `sync.Atomic`. `set_level` and `get_level` use `sync` without `state`. Structured events can transfer an owned `str.Buf` to a caller-provided `Sink`. The built-in helpers write one NDJSON line to stderr.

[`std/crypto`](std/crypto.qq) provides `hmac_sha256_into` and the streaming `HmacSha256` state. The one-shot function and `finish_into` method write a 32-byte tag into caller-provided storage without heap allocation. `fork` copies the state for independent suffixes. The [qq-hash benchmark](bench/apps/hash/) uses the streaming state to append an HMAC tag to its manifest.

[`std/gzip_enc`](std/gzip_enc.qq) offers levels 1, 6 and 9, with 6 as the default. For one-shot inputs from 10 to 65,535 bytes, the encoder compares the fixed-Huffman path with dynamic Huffman. Other sizes use the fixed-Huffman path, which can fall back to stored blocks. Streaming uses `encoder(level uint=6)`, emits dynamic-Huffman blocks with a stored-block fallback, and keeps 32 KiB of history plus up to 65,535 pending bytes. Compare decompressed bytes when checking a round trip.

[`std/gzip`](std/gzip.qq) verifies concatenated gzip members as a stream and can enforce a decoded-byte limit without retaining the full decoded output. The `qq-gzip` example exposes this as `-t INPUT|- [MAX_BYTES]`.

[`std/tls_net`](std/tls_net.qq) supports TLS 1.3 with either pinned raw Ed25519 server keys or WebPKI X.509 validation. WebPKI accepts RSA PKCS#1, RSA-PSS, ECDSA P-256/P-384 and Ed25519 certificate signatures. TLS `CertificateVerify` accepts RSA-PSS, ECDSA P-256/P-384 and Ed25519. WebPKI uses system trust, a PEM CA bundle or an OpenSSL hash directory. [`std/http_tls`](std/http_tls.qq) uses WebPKI validation for HTTPS. With a nonempty `server_pk`, raw-key `dial` verifies the pin without validating hostnames or certificate chains. An empty key disables authentication in this raw-key mode. The hybrid `X25519MLKEM768` exchange uses the [`std/pq`](std/pq.qq) module.

`qq build -g` emits `#line` directives for C11 output, DWARF for native builds and ELF64 function symbols on `x86_64-linux`, `aarch64-linux` and `riscv64-linux`. Debug traps on the three direct Linux targets include up to 64 function, file and line frames. `qq run -t interp` prints a trap stack trace.

## Exit-Code Contract (`Stable v0.7+`)

These codes cover the stable command surface. [Package commands](#package-manager-json-commands-evolving) can also exit `1` for usage errors.

- `0` — Success: clean check, passing (or passing + skipped) test run, verification with `disproved == 0`, valid package verification, or clean `qq serve` shutdown on `stdin` EOF.
- `1` — Operational or program failure: lex/parse/type/safety/check errors, failed tests, files needing formatting under `qq fmt --check`, `disproved > 0` verification obligations, missing/unreadable source files, missing/ambiguous symbol query (`qq impact`, `qq sym`), failed package verification, or failed atomic `--fix` write/rollback.
- `2` — Invocation or CLI error: unknown flags, missing required arguments, invalid integer limits (for example `--stack-limit` overflow or missing value), or incompatible flag combinations (for example `--atomic` without `--fix`, or `--atomic --dry-run --fix`). When `--json` is passed to `check`/`c`, `safety`, `cost`, `sigs`/`s`, `map`/`m`, or `verify`/`v`, exit `2` emits `{"ok":false,"errors":[{"code":"E001","file":"<input>","line":1,"col":1,"msg":"..."}]}` on `stdout` with empty `stderr`.
- On success, structured `qq` commands with `--json` emit one JSON value on `stdout`. Timings and child test logs go to `stderr`, which stays empty for clean checks without timings and the exit-2 errors above. On failure, consult the command’s error format before decoding.

## CLI JSON Envelopes

The schemas below apply to `qq` unless they explicitly name Stage 0. For example, `qqc sigs --json` labels function effects `effects` where `qq` uses `uses`, and `qqc test --jsonl` retains the Stage 0 stream of one object per case followed by a summary.

With `--json`, `sigs`, `map`, `verify`, `sym`, `refs`, `context` and their presets report load and parse errors with the `qq c --json` envelope `{"ok":false,"errors":[...]}` and exit 1. Type errors use the same envelope when the command runs the checker. If verification completes but disproves an obligation, it still exits 1 and returns the verification report.

`sym`, `refs` and `context` can answer queries when type checking fails. `sym --json` returns one object for a single declaration and an array for multiple declarations. The `sym` field of `context --json` follows the same rule. SDK file names in these results use `std/<module>.qq`. If the requested symbol is absent, `sym` and `context` with `--json` return `{"ok":false,"err":str,"query":str}` and exit 1. A reference search with no matches succeeds with `[]` or `0` under `--count`.

Consumers MUST tolerate additive fields on every JSON object, treat human-readable `msg` and `err` strings as display text, and route logic by boolean `ok`, diagnostic `code`, and documented keys. All `line` and `col` fields are 1-based. Each byte range `p: [start, end]` uses half-open UTF-8 byte offsets `[start, end)` into the unmodified source file.

### `qq c --json`, `qq check --json`, `qqc check --json`, & Legacy `qqc check --jsonl` (`Stable v0.7+` / `--jsonl` `Evolving`)

- Single-object envelope: `{"ok": bool}` plus optional `"errors": [Diag]`, `"warnings": [Diag]`, `"fixed": uint`, `"edits": [Edit]`, and `"dead": str` (when `--dead` finds unused symbols).
- `Diag` object: `{"code": str, "file": str, "line": uint, "col": uint, "msg": str}` plus optional `"mutation": {"file": str, "line": uint, "col": uint}` (on `E130` when the checker can identify an invalidating write, with one representative site for branching paths), optional `"binding": {"file": str, "line": uint, "col": uint}` (on `E130` at a known local declaration or control-flow header, even after reassignment) and optional `"suggest": {"p": [uint, uint], "s": str}` (on `E107`/`E108`/`E109`/`E115` when a unique single-edit spelling correction exists).
- Compiler-specific diagnostic fields (`Evolving`): `bin/qq` may include `"fix": "add_try:..." | "add_err:..." | "add_eff:..." | "replace_colon:..."`, while Stage 0 `qqc` may include `"level": "error"|"warning"` and `"fix": {"line": uint, "p": [uint, uint], "old": str, "new": str}`. Cross-compiler consumers MUST apply source patches from the top-level `"edits"` array rather than per-diagnostic `"fix"`.
- `qq check --fix --dry-run --json` (`Stable v0.7+`): Runs one repair pass without modifying files. When edits are available, the response includes `"fixed": uint` and `"edits": [{"file": str, "p": [uint, uint], "s": str}]` in descending byte-offset order per file so consumers can replay edits sequentially on original bytes. `--fix` repairs selected `E017` blocks, `E104`, `E105` and `E112`. If an `E105` lists `mem` among the missing effects, the compiler reports the full set without offering an edit for that diagnostic. For a redundant `:` before a braced statement block, the edit replaces that byte with an empty string or one space to keep adjacent tokens separate. The same repair applies to `peek() uint: { buf byte[64]; buf[0] as uint }` because the explicit scalar result rules out an anonymous record. Ambiguous record literals receive no such edit. It never applies `"suggest"` spans automatically. `qq check --fix --atomic` rechecks repaired files in memory before publishing writes with best-effort multi-file rollback on write failure.
- Read-only checks resolve a missing `std/NAME` or `std/NAME.qq` root through the SDK, as in `qq serve`. An existing literal path takes precedence. All `--fix` modes, including previews, use only the requested paths or manifest roots.
- Legacy `qqc check --jsonl` (`Evolving`, Stage 0 only) emits nothing on clean success. If there are diagnostics, it streams one `Diag` JSON object per line in discovery order followed by an optional `{"fixed": uint, "edits": [Edit]}` summary line.

### `qq explain E130 [--json]` (`Evolving`)

Look up one registered `E` code with three decimal digits. The compiler reads its built-in guidance without loading a project. `qqc explain` delegates to `bin/qq`. JSON success returns `{"ok":true,"code":str,"level":"error"|"warning","msg":str,"action":str}`. Treat `action` as guidance and recheck any change. Unallocated codes return `{"ok":false,"err":str,"query":str}` with exit `1`. Invalid syntax returns the `E001` invocation envelope with exit `2`.

### `qq safety --json` (`Stable v0.7+`)

- Load and parse errors return `{"ok":false,"errors":[Diag]}` without counters. After parsing, one object covers the requested modules and their dependencies. It has the form `{"ok": bool, "unsafe_blocks": uint, "trust_arena": uint, "uses_mem": uint, "uses_mmio": uint, "uses_state": uint, "root_unsafe_blocks": uint, "root_uses_mem": uint, "root_uses_mmio": uint, "root_uses_state": uint, "root_extern": uint, "extern": uint, "axioms": uint, "ownership_errors": uint, "possible_leaks": uint, "unchecked_operations": uint|null, "unresolved_obligations": uint|null, "reachable_trust_count": uint|null, "reachable_extern_count": uint|null}` plus optional `"errors": [Diag]` and `"warnings": [Diag]`.
- `--tests` includes development dependencies and follows calls from tests in the requested files. The files must belong to one project. When link declarations are present, the response can include `"native_link": [{"package": str, "libs": [str], "pkg_config": [str], "search": [str]}]`.
- `unsafe_blocks` counts `trust` and `trust arena` blocks. `uses_mem`, `uses_mmio` and `uses_state` count functions and methods that explicitly declare each effect. `extern` counts external function declarations. The corresponding `root_` fields count declarations and blocks in the requested files, including unused ones. They exclude imports.
- `root_unresolved_obligations`, `std_unresolved_obligations` and `dependency_unresolved_obligations` split `unresolved_obligations` by source. The compiler counts SDK code under `std`, other requested files under `root` and remaining imports under `dependency`. Each count is an unsigned integer when checking succeeds. Their sum equals `unresolved_obligations`.
- When checking succeeds (`unchecked_operations` is non-null), the object also includes `"mem_calls": uint`, `"raw_pointer_ops": uint`, `"mem_casts": uint`, `"global_accesses": uint`, `"proved": uint`, `"disproved": uint`, `"assumed": uint`, `"reachable_trust_count": uint`, `"reachable_extern_count": uint`, `"reachable_trust_sites": [ReachTrustSite]`, and `"reachable_externs": [ReachExtern]`, satisfying `unchecked_operations == mem_calls + raw_pointer_ops + mem_casts` (`mem_calls` includes calls with `mmio` and `global_accesses` is separate), `reachable_trust_count == len(reachable_trust_sites)`, and `reachable_extern_count == len(reachable_externs)`.
- Reachability starts at `main` when present. For a library it starts at public and `pkg` functions and methods in the requested root files, including generic declarations with no concrete instance. Private names and methods on private receivers are not entry points. If the library has no entry points, root `test` blocks take their place. Both modes include startup global initializers with side effects. The library scan follows named references in generic source and includes branches that a specialization can remove. Calls that depend on a type argument need a concrete instance to resolve. Each `ReachTrustSite` is `{"fn": str, "file": str, "line": uint, "trust_blocks": uint, "trust_arena": uint, "uses_mem": bool, "is_std": bool}` (deduplicated per source declaration across generic specializations, sorted deterministically by `(file, line, fn)`), and each `ReachExtern` is `{"symbol": str, "c_name": str, "file": str, "line": uint}` (sorted deterministically by `(file, line, symbol, c_name)`). File paths are normalized to relative or `std/...` paths without host `/Users/` or `/tmp/` prefixes.
- A `ReachTrustSite` with a declared or inferred `mmio` effect also includes `"uses_mmio": true`. Other sites omit this field.
- When checking fails, the compiler skips verification and reachability. `unchecked_operations`, `unresolved_obligations`, its three source counts, `reachable_trust_count` and `reachable_extern_count` are `null`.
- For the `"ok"` field, `"ok": true` means zero check errors and `disproved == 0`. Strict consumers MUST inspect `"unresolved_obligations"`, `"assumed"`, `"reachable_trust_count"`, and `"reachable_extern_count"` separately because each may still be non-zero.

### `qq audit --json` (`Evolving`)

The audit counts source declarations and calls, including unused code. Its JSON summary fields are `files`, `lines`, `trust`, `trust_arena`, `uses_mem`, `uses_mmio`, `asm_u32`, `extern`, `axioms` and `tcb_files`. Without `--summary`, the object also has an `items` array. Each item contains `file`, `line`, `kind` and `name`. Kinds are `trust`, `trust_arena`, `uses_mem`, `uses_mmio`, `asm_u32` and `extern`. Use `--summary` for totals alone or `--no-deps` to count only the requested files.

### `qq cost --json` (`Stable v0.7+`)

- Success envelope: `{"ok": true, "functions": [FnCost]}` covering all checked functions, generic specializations, lambdas, and tests declared in the directly requested root files (omitting synthetic compiler drop helpers).
- `--fn NAME` selects a single declaration across all loaded modules using the same names as `qq impact`. A generic yields all checked specializations, possibly none. Pass an exact, module-qualified `name` from a generic row to select that specialization alone. Queries never create new specializations. When loaded modules declare types with the same name, their labels include module qualifiers, also inside nested type arguments. Copy names from the current check. If two checked functions still print identically, both `cost --fn` and `ownership` report ambiguity. Missing or ambiguous names return `{"ok":false,"err":str,"query":str}` with exit `1`.
- For generic specializations and results containing owned closures, `return_type` shows the checked result. For example, two `par.spawn` calls can return `Future<uint>` and `Thread`. The exact `name` selects a specialization even when two results share a display label.
- `FnCost` base fields: `{"file": str, "line": uint, "col": uint, "kind": "fn"|"lambda"|"test", "name": str, "inferred_effects": [str], "frame_est_bytes": uint, "stack_est_bytes": uint|null, "alloc_sites": uint, "realloc_sites": uint, "has_indirect_call": bool, "calls_extern": bool}`.
- `"stack_est_bytes"` uses the `--stack-limit` static call-chain model (excluding runtime startup and `extern` frames) and becomes `null` on recursion or unresolved indirect calls. `"alloc_sites"` and `"realloc_sites"` count direct builtin call sites in the function body, not runtime execution counts or callee allocations.
- On check error, emits `{"ok": false, "errors": [Diag]}` with exit `1`.

### `qq impact NAME [--tests] [--count] --json` (`Stable v0.7+`)

- Without `--count`, the command emits a JSON array `[ImpactRow, ...]` ordered by shortest static dependency depth, where each `ImpactRow` is `{"file": str, "line": uint, "col": uint, "depth": uint, "kind": "fn"|"test", "name": str}`. Edges cover direct calls, global initializers, function values, interface conversions, and compiler-generated helpers. The analysis may miss dynamic dispatch targets.
- With `--count`: emits the non-negative integer total on `stdout`.
- On missing or ambiguous symbol query: emits `{"ok": false, "err": str, "query": str}` with exit `1`. On check error: exits `1` with check diagnostics.

### `qq ownership NAME [--full] [--json]` (`Evolving`)

`qq ownership Buf.as_str --json std/str.qq` emits `{"ok":true,"name":"str.Buf.as_str","params":["self"],"return_owning":false,"return_from":["self"],"arena_from":[],"may_mutate":[]}`.

- `--full` adds the `sig` spelling used by `qq find` and the fields of the matching `qq cost --fn NAME` record except `kind`. `inferred_effects` comes from the checker. The signature shows the source declaration. `alloc_sites` and `realloc_sites` count direct sites only. Both can be zero when a callee allocates. A `null` stack estimate means the call chain has no known bound.
- `params` lists the receiver, if any, followed by parameters in declaration order. The other arrays use the same names and order.
- `takes_ownership` lists explicit by-value parameters of owning type, including optional owners. Ownership transfers when the call starts, even if it returns an error. The list excludes `self`, pointers and slices. An empty list is omitted.
- `return_owning` classifies the result type. An optional owner still has an owning type when the runtime value is `none`. `return_from` lists possible input dependencies, including borrows and transfers. `arena_from` lists possible arena sources. `may_mutate` lists inputs flagged by the checker's parameter mutation summary. An empty array alone cannot establish independence or purity.
- For generic specializations and results containing owned closures, brief and `--full` output include the same `return_type` as `qq cost`. For the [progress example](SPEC.md#types), text shows `return_type=<closure(b byte) uint uses alloc>` and JSON includes `"return_type":"<closure(b byte) uint uses alloc>"`. For a closure, the label describes invoking it. The `--full` signature and effects still describe the function that returns it.
- Optional `may_store` lists parameter dependencies the checker found for writes through an input. For `View.set(s str): src=s`, the entry `{"into":"self","from":["s"]}` means the receiver may retain a view of `s`. `arena_from` identifies arena sources within `from` when present. Destinations and sources follow declaration order. A missing entry does not prove that a parameter cannot escape.
- Optional `scalar_only` lists inputs whose mutations the checker confined to scalar fields. Optional `return_field` names the receiver field that supplies a returned byte view. For example, `qq ownership Reader.take --json std/bytes.qq` reports `"scalar_only":["self"]` and `"return_field":"src"`. A missing key means the checker offers no such proof. A caller must still preserve the storage that backs the view.
- For generics, copy the exact `name` from a `qq cost --fn NAME` row, for example `qq ownership 'main.id<uint>' --full --json main.qq`. The signature retains the declared type parameters. Ownership and cost reflect the checked type arguments. Quote the label as one shell argument. In `qq serve`, use the label directly, including any spaces within type arguments.
- Qualify ambiguous names with the receiver or module. Missing or ambiguous names, bare generic declarations, unavailable summaries and functions with more than 63 explicit parameters return `{"ok":false,"err":str,"query":str}` with status 1. When type checking succeeds and the only errors are ownership diagnostics, a computed summary remains available. The query exits with status 0 and adds `ownership_errors`, the number of diagnostics in the loaded program. Run `qq check` to see them. Other check failures return the usual diagnostic envelope. Invalid arguments exit with status 2.

### `qq find [--all] TERMS... --json` (`Evolving`)

- Returns up to 20 public standard library declarations by default (or every matching declaration with `--all`) as an array of `{"mod": str, "name": str, "line": uint, "sig": str}`. Plain text output adds a `... (+N more of M, use --all or narrow query)` line whenever matches are truncated. Fallible functions can also include `"errs": [str]` with error tags or `["*"]` for an unspecified set. Line numbers start at one. Method names include their receiver. An empty array means no match.
- Explicit batches, such as a comma-separated list or two or more arguments containing spaces, return one `{"query": str, "hits": [Hit]}` object per distinct query after deduplication. A batch reduced to one unique query returns the usual flat array. Bare words are combined as one AND query. If that search has no hits, qq returns per-argument objects only when at least two distinct arguments match.
- Terms separated by whitespace must all match. Matching uses ASCII case-insensitive word prefixes in module names, declaration names, signatures and attached documentation. Exact names rank highest, with matching case first. Module prefixes get more weight when the documentation also names that module. After literal hits, `buffer`, `string`, `vector`, `source`, `output` and `destination` can also match `Buf`, `str`, `Vec`, `src`, `out` and `dst` (or `out`) respectively as complete names or signature words. Ties follow module and source order. Search uses parsed declarations and does not infer effects or prove claims in comments.
- A module read or parse failure gives `{"ok": false, "err": str, "query": str}` and exit status 1. Empty queries and unknown flags give E001 and exit status 2.

### `qq lint [--fix] [--json]` (`Evolving`)

- Lint checks named roots or the project entry. It reports `E131` ownership warnings, `L001` for unreachable functions, `L002` for trailing whitespace and `L003` for a missing final newline. JSON diagnostics use the `warnings` array. Lint warnings return exit status 1 without entries in `errors`.
- `--fix` repairs trailing whitespace and final newlines after a clean recheck. It does not repair `E131` or unreachable functions. JSON includes `fixed` when formatting repairs are applied.

### `qq sigs --json` / `qq s --json` (`Stable v0.7+`)

- `qq s --json` and `qq sigs --no-deps --json` parse only the requested roots, without inferring return types or effects. They include `_` and `pkg` declarations unless given `--pub`. `qq sigs --json` and `qq s --layout --json` type-check and omit private and package-only functions. For inferred effects, including those of private helpers, use `qq cost --json`.
- Stage 0 `qqc sigs --no-deps` still checks dependencies and limits the output to the requested roots. `qqc s` delegates to `qq`.
- The result is `{"modules": [ModSig]}`. Each `ModSig` has `"name": str`, optional `"file": str` (with `--lines`), and optional arrays `"consts"`, `"globals"`, `"enums"`, `"structs"`, `"ifaces"`, `"err_aliases"` and `"fns"`.
- Each `"enums"` entry contains `{"name": str, "variants": [str]}` with optional `"tagged": true`, `"non_exhaustive": true`, `"type_params": [str]`, `"payloads": [{"name": str, "fields": [{"name": str, "ty": str}]}]` (payload metadata is additive while `"variants"` stays a flat list of names), optional `"size": uint` / `"align": uint` (with `--layout`), and optional `"line": uint` (with `--lines`).
- Each `"structs"` entry contains `{"name": str}` with optional `"packed": true`, `"type_params": [str]`, `"fields": [{"name": str, "ty": str, "offset"?: uint, "pkg"?: true}]`, `"size": uint`, `"align": uint`, and `"line": uint`. With `--pub`, package-visible fields are omitted.
- Each `"ifaces"` entry has a `"name"` and an optional `"methods"` array in declaration order. Each method has a `"name"` and the same optional `"params"`, `"ret"` and `"uses"` fields as a function. With `--lines`, the interface and each method include a one-based `"line"`.
- `"fns"` entries: `{"name": str}` (methods formatted as `"Recv.method"`) plus optional `"type_params": [str]`, `"params": [{"name": str, "ty": str, "use"?: true, "default"?: str}]` (receiver type params listed before method type params), `"ret": str`, `"errs": [str]`, `"uses": [str]`, `"trust": true`, `"arena": true`, and `"line": uint`.
- A parameter includes `"default"` only when the declaration supplies a default argument. Its value is the expression formatted for display, such as `"2 + 3"` or `"false"`. Use key presence to detect a default. Spelling can differ from the source and complex expressions can be abbreviated.
- Optional `req` and `ens` fields contain arrays of contract expressions in declaration order in both parsed and checked output. Empty arrays are omitted. These display expressions preserve grouping for supported forms and may abbreviate complex expressions or nesting beyond 16 levels with `...`.
- Checked signatures use the same display label for owned closures in non-generic results (`ret`) and globals (`ty`), including type arguments such as `Box<<closure(n) uint uses alloc>>`. Full maps use it for non-generic results (`r`). Distinct closure types can share a label. You cannot write it as a type annotation.
- Parse-only signatures omit inferred results. Checked signatures and full maps also omit inferred generic results. At a resolved generic call, LSP hover and signature help retain the declared parameters and show the checked result, errors and effects for that call.

### Typed error payloads (`Evolving`)

Both compilers check typed error payloads. Save this as `offset.qq` and run `qq sigs --json offset.qq`.

```qq
type Read=eof|bad(uint)
read() uint!Read: fail bad(3)
recover() uint: read() !bad(n): n !eof: 0
```

Each entry in `err_aliases` has a `name` and a `tags` array. Here `Read` has `"tags":["bad","eof"]` and `read` has `"errs":["bad","eof"]`. Both include `"err_payloads":{"bad":"uint"}`. This optional object maps only tags with payloads to their displayed types. Checked generic signatures can keep alias names and type parameters. An unspecified error set can appear as `["*"]`.

`build`, `run` and `test` reject payload declarations and `fail tag(value)` in any loaded module, even in unused code. This includes interpreter runs. `qq test --json` reports a failed `<compile>` case.

### `qq map --json` / `qq m --json` (`Stable v0.7+`)

- Envelope: `{"mods": [ModMap]}`.
- Full mode (`qq map --json`): each `ModMap` includes `"m": str` (module name), optional `"e": [str]` (imported module names, omitted with `--no-edges`), optional `"S": [str]` (structs), optional `"E": [str]` (enums), optional `"fn": [{"n": str, "a": uint, "r"?: str, "err"?: str, "u"?: str}]` (function/method name, arity, return type, error tags or `"*"`, comma-joined effects), and optional `"l": {name: line}` (with `--lines`).
- Summary mode (`qq map --summary --json` / `qq m --json`): `"S"`, `"E"`, and `"fn"` hold integer declaration counts instead of symbol arrays.

### `qq verify --json` / `qq v --json` (`Stable v0.7+`)

- Envelope: `{"proved": uint, "disproved": uint, "unknown": uint, "assumed": uint, "elidable": uint, "cert": str}` plus optional `"obligations": [{"fn": str, "line": uint, "kind": str, "status": "proved"|"disproved"|"unknown"|"assumed", "detail"?: str}]`.
- `"cert"` is a deterministic 64-hex SHA-256 digest of the verified function/extern inputs and obligation results (not a formal proof object). `--brief` / `qq v --json` filters `"obligations"` to unresolved/disproved items while keeping top-level counts intact.
- `--root-only` keeps obligations from selected files and obligations without a file. The `"omitted"` object counts hidden obligations by status after any `--brief` filter. The global counts, certificate, exit status and SMT export stay the same.

### `qq test --json` / `qq t --json` / `qq d --json` (`Stable v0.7+`)

- Envelope: `{"total": uint, "passed": uint, "failed": uint}` plus optional `"skipped": uint` (present when `skipped > 0`, e.g. unsupported tests with `-t interp`) and optional `"cases": [{"file": str, "name": str, "skipped"?: true, "ok": bool}]`.
- Stage 0 `qqc test --json` uses the same envelope. A case can also include `detail`. Use `qqc test --jsonl` for the legacy stream with `test` in place of `name` and a final `"summary":true` record.
- Explicit files select only tests declared in those roots. With no files, `qq test` selects the manifest entry and all `.qq` files under the configured source directory in path order. Discovery skips symbolic links and stops with an error above 64 levels or 4096 files. Both `-k substr` and `--filter substr` select names containing `substr` before test-driver generation. Each root is still checked when no tests match. With `--json`, child test output goes to `stderr`.
- `--affected`, `impact`, `ownership` and `cost --fn` try canonical names first. A qualified name can also use an explicit import alias if every use of the alias across the loaded modules resolves to one module.
- `--affected NAME` accepts one root or the manifest entry. It selects tests in that root and its imports with a static dependency on the function or method, following the same transitive paths as `impact --tests` including generated cleanup. Results identify the file declaring each test. A call through a known local function pointer or a known field of a local record keeps the dependency on its initializer. Unknown calls conservatively retain possible callers among root tests. An affected startup initializer keeps all root tests. `-k` further filters by name. Missing or ambiguous symbols fail with an `<affected>` case. Qualify the name with its module or receiver.

### `qq update --json` (`Evolving`)

On success, `qq update --json` exits 0 and prints `{"ok":true,"changed":bool,"version":str}` with the installed version. Add `--check` to query the latest release without installing it. The reply then includes `"available":str` and `"changed":false`. Use `--version X.Y.Z` to install a specific release. You cannot combine `--check` and `--version`.

Treat a nonzero exit as failure. Reported errors use `{"ok":false,"err":str}`. Diagnostic text goes to stderr.

### Package Manager JSON Commands (`Evolving`)

`qq init [--lib] NAME --json` returns `{"ok":true,"dir":str,"lib":bool}`. The directory string preserves the requested spelling. Errors return `{"ok":false,"err":str}` with exit `2` for invalid arguments or `1` for filesystem failures. These JSON responses leave stderr empty. Existing source files are preserved. Existing manifest behavior stays compiler-specific, with the selfhost rejecting a present manifest and Stage 0 preserving app manifests. Selfhost help requests use human-readable output. Stage 0 retains its usage error for `init --help --json`, encoded as JSON with exit `2`.

- `qq list --json` returns an array of locked packages with `name`, `ver`, `sha`, `uses` and an optional `deps` array of dependency names. It checks the hash and effects of each cached package before printing any rows. If a tree is missing, its row includes `"cached":false` and `uses` comes from the lockfile. The text listing marks these rows `[uncached]`.
- `qq info NAME --json` requires a cached package and checks its hash and effects. It returns a list entry with a full `sha256`, the resolved `commit` when available for Git, and optional `sigs` (an array of signatures). `sha` is the first 12 hex digits of `sha256`.
- `qq add SOURCE --json` and `qq get SOURCE --json` return `{"ok":true,"pkgs":[...]}` for the requested packages. Each row has the same fields as `info` except `sigs`. With `--dry-run` the response is `{"dry":true,"pkgs":[...]}`. A preview can populate the cache but leaves `qq.toml` and `qq.lock` unchanged.
- `add`, `get` and `rm` stage changed manifest and lock contents before publishing. They check the revisions read during resolution and attempt to restore already-published proposals after a write failure. A failed restoration appends `rollback_fail:<file>` to the reported error. Byte-identical files retain their metadata. Changed files request mode `0600`, subject to umask, and other file metadata is not preserved. Publication uses per-file replacement, and concurrent writers require external coordination. Process crashes can leave partially published metadata.
- `qq sync --json` returns `{"ok":true,"n":uint,"cached":uint,"fetched":uint}`. An invalid manifest fails before resolution. If present, `name` and `version` must be strings with a valid project name and semantic version. Each entry under `[deps]` takes a quoted version, `"latest"` or a single-line inline table. With `--locked`, success requires an existing matching lock and a complete cache. `fetched` is zero.
- `qq pkg-verify --json` checks the manifest against the lockfile, including dependency edges, local sources, cached tree hashes and package effects. A project with no dependencies can omit the lockfile. Success returns `{"ok":true,"n":uint}`. Cache errors return `{"bad":[{"name":str,"err":str}],"ok":false,"n":uint}` with exit `1`. Other mismatches use the package error format below.
- `add` (including `--dry-run`), `sync` and `pkg-verify` check [dependency permissions](SPEC.md#ecosystem--package-manager) in the root `qq.toml`. A missing grant for `trust`, `mem` or `extern` gives `{"ok":false,"err":str}` and exit `1`. Importing the dependency can also give `E105` during `qq check`. `list` and `info` can still describe a package when its grant is missing.
- Package command errors use `{"ok":false,"err":str}` with a nonzero exit. Usage errors can exit `1` (`qq add --bad --json`) or `2` (`qq cache bogus --json`). Check the status before reading a success response.

## Persistent `qq serve` Protocol (`Stable v0.7+`)

`qq serve [files...]` runs a single read-only query process until `stdin` reaches EOF. While inputs are unchanged, it can reuse checked results and the reverse call graph. After a source edit, it can reuse parsed modules. The next semantic query rechecks the changed program.

- **Framing** uses line-delimited UTF-8 over `stdin` and `stdout`. Lines end in `\n`. The server also accepts `\r\n`. The maximum request line length is `4096` bytes excluding `\n`. Every request produces exactly one single-line JSON reply terminated by `\n`. Closing `stdin` (EOF) flushes pending replies and exits with status `0`.
- **Supported requests:**
  - `c` — returns the exact `qq c --json` object (`{"ok":true}` or `{"ok":false,"errors":[...]}`).
  - `safety` — returns the exact `qq safety --json` object.
  - `cost [--fn NAME]` returns the corresponding `qq cost --json` object.
  - `s` — returns `{"ok":true,"out": str}` containing `qq s` (signatures of requested root files, parse-only).
  - `x NAME [-b N | --bytes N]` — returns `{"ok":true,"out": str}` containing `qq x NAME` (definition, callees, references), capped to `N` UTF-8 bytes (`N >= 4`). The suffix `...\n` marks truncation.
  - `refs NAME [--count]` — returns `{"ok":true,"out":[...]}` with the same direct reference rows as `qq refs NAME --json`. Each row has `file`, `line`, `col`, `in` and `src`. With `--count`, `out` is the number of rows. A missing name gives an empty list or zero. Reference searches need a successful parse and work even when type checking fails.
  - `impact NAME [--tests] [--count]` — returns `{"ok":true,"out": [ImpactRow]}` or `{"ok":true,"out": uint}` (with `--count`).
  - `ownership NAME [--full]` returns the corresponding `qq ownership` JSON object directly (`Evolving`).
  - `find TERMS...` returns `{"ok":true,"out":[...]}` with the same ranked rows as `qq find --json`. Send plain whitespace-separated terms, for example `find parse decimal`. The search covers the entire standard library even if the project fails to load. The session reuses the index only while module paths and file contents still match. Missing terms or flags return `{"ok":false,"err":"expected find TERMS..."}`.
- **Error replies** for oversized lines use `{"ok":false,"err":"request exceeds 4096 bytes"}`. Invalid UTF-8 lines return `{"ok":false,"err":"invalid UTF-8 request"}`. Malformed commands return `{"ok":false,"err":"expected c | safety | cost [--fn Name] | s | x Name [-b N] | refs Name [--count] | impact Name [--tests] [--count] | ownership Name [--full] | find TERMS..."}`. Missing or ambiguous `impact` or `cost --fn` symbols return `{"ok":false,"err": str, "query"?: str}`. Check or parse failures return `{"ok":false,"errors":[...]}` matching `qq c --json`.
- **Fresh-process equivalence** holds across file edits. After decoding a reply and accounting for the wrappers above, its result MUST match a fresh `qq` invocation. Compare the exact CLI text for `s` and `x`, and decoded JSON values for structured queries. `bench/query_session.py` checks same-mtime rewrites, symlink swaps, manifest edits and added or removed peer modules.

## Editor Refactoring (`Evolving`)

`qq lsp` advertises `prepareRename` and `rename` when the client supports `workspace.workspaceEdit.documentChanges`. A rename returns a `WorkspaceEdit` with `documentChanges`. Each open document carries its current signed 32-bit version. Closed files carry `null`. Positions and ranges use UTF-16 code units. The server returns edits without writing files. Application and version conflict checks depend on the client.

Plans use unsaved open buffers, recheck affected roots and verify that the renamed declaration retains the same reference bindings. Workspace discovery visits local `.qq` files beneath `workspaceFolders`, falling back to `rootUri`, the manifest source directory or the active file's directory. It does not follow directory symlinks. Limits are 4,096 source files, 4,096 directories, depth 128, 1 MiB per source and 8 MiB of source in total. Unreadable or unparseable candidates reject the operation.

Rename rejects captures, conflicting snapshots, unchecked bindings, dependency edits and changes requiring coordinated structural interface or generic member updates. It also rejects changes to the `main` entry point, automatic `close` cleanup, implicit `next` iteration and implicit extern linker names. Reflection strings and other string-based name lookups remain unchanged. These limits can reject a valid manual rename.

Invalid positions return JSON-RPC error `-32602`. A rename that cannot be validated returns `-32803`. Clients without versioned edit support receive `-32601` for rename requests. The regression suite is `bench/lsp_session.py`.

## Diagnostic Code Permanence (`Stable v0.7+`)

Allocated diagnostic codes are permanent and NEVER reassigned to a different meaning. Retired codes remain reserved tombstones. New checks allocate unused numbers.

- **CLI & Lexer (`E001..E007`)** — `E001` CLI invocation / input / file I/O / mixed-tab indentation error. `E002` numeric literal overflow or malformed float/radix or inconsistent dedent. `E003` unterminated/unescaped string or f-string literal. `E004` invalid/non-ASCII/unterminated char literal. `E006` unexpected character. `E007` invalid escape sequence.
- **Parser & Syntactic Limits (`E010..E020`)** — `E010` missing expressions, expected delimiters and malformed f-string interpolation. `E011` expected token. `E012` unexpected top-level token. `E013` invalid test declaration. `E014` malformed parameter list or forbidden default in `extern` or `iface`. `E015` invalid array length expression. `E016` expected indented block. `E017` unbraced `: a; b` multi-statement body or redundant `:` before a braced statement block. `E018` invalid struct shorthand, empty f-string `{}`, or empty/non-terminating `else { ... }` guard. `E019` invalid interface method declaration. `E020` parser nesting (`512`) or generic monomorphization (`64` depth / `8,192` total / `4,096 B` per mangled name in the compiler’s internal encoding) limit exceeded.
- **Semantic & Type System (`E100..E124`)** — `E100` fallback/generic semantic error. `E101` unknown effect. `E102` unknown type. `E104` undeclared error tag (autofixable). `E105` undeclared effect, denied dependency capability or forbidden foreign/container field write (no automatic edit if `mem` is missing). `E106` compound-assign to undeclared variable. `E107` unknown enum variant or pattern error (optional `suggest`). `E108` undefined identifier or duplicate struct literal field (optional `suggest`), nonconstant default or required parameter after a default. `E109` undefined field or method (optional `suggest`). `E110` call to non-callable value or invalid `with` target. `E111` wrong argument arity. `E112` unhandled fallible call (autofixable). `E113` access to a file-private `_` name from another file or to a `pkg` name from another package. `E114` immutable/`const` mutation or coercion. `E115` unknown or excess literal field (optional `suggest` on explicit names). `E116` type/range/mixed-sign/return/cleanup/inference mismatch or incomplete enum match. `E117` type/frame size `> 1 GiB` or recursive value cycle. `E118` ambiguous wildcard import. `E119` `break`/`continue` without an enclosing loop body (a condition, bound, iterable or filter targets the nearest outer loop). `E120` error-tag FNV-1a hash collision. `E121` unknown or duplicate named argument. `E124` invalid constant declarations and nonconstant `asm_u32` arguments.
- **Ownership, Borrowing, Safety, & Resource Limits (`E122..E123`, `E130..E136`)** — `E122` stack or arena escape, escaping scoped `Fn`, or borrowed capture in an owned closure. `E123` use-after-move, use-after-close, double-close, partial-field drop, or ambiguous multi-owner close. `E130` borrow/iterator/stale-pointer invalidation (optional `mutation` and `binding` locations). `E131` discarded-owner/projection leak warning (`--warn-leaks`, `qq safety`). `E132` call-site or expression aliasing XOR mutability. `E133` uninitialized non-null `*T`/`iface`/`fn` or forbidden zero-init opaque resource. `E134` thread transfer (`Send`) or shared read (`Sync`) restriction. `E135` `--freestanding` violation. `E136` `--stack-limit <bytes>` violation.

## CLI Preset Permanence (`Stable v0.7+`)

Single-letter presets are permanent aliases that forward all additional flags (including `--json`, `-k`, `-b`, `--fix`, `--warn-leaks`) and file arguments identically to their long expansions:

| Preset | Permanent Expansion | Purpose |
| --- | --- | --- |
| `qq c` | `qq check --compact` | Fast compact type, effect, and ownership check |
| `qq t` | `qq test --fail-only` | Run inline `test` blocks in requested root files |
| `qq d` | `qq test --diff --fail-only` | Differential test across compiled backend and interpreter |
| `qq s` | `qq sigs --no-deps --lines` | Parse-only public/private signatures with line numbers unless `--layout` requests checking |
| `qq m` | `qq map --summary` | Module dependency and declaration count summary |
| `qq x` | `qq context --dense` | Symbol definition, callees, and references (`-b N` text byte cap or `--json`) |
| `qq v` | `qq verify --brief` | Static obligation proof summary (`bounds`, `div0`, contracts) |

## Reserved vs Contextual Keywords (`Stable v0.7+`)

- **Reserved keywords (31 total, exact parity across `selfhost/src/lex.qq` and `src/lexer/token.rs`):** `as`, `break`, `catch`, `const`, `continue`, `defer`, `elif`, `else`, `enum`, `extern`, `fail`, `false`, `fn`, `for`, `if`, `iface`, `import`, `in`, `match`, `mut`, `none`, `packed`, `pub`, `return`, `struct`, `test`, `true`, `trust`, `type`, `uses`, `while`. Reserved keywords cannot be used as identifiers.
- **Contextual keywords (usable as normal identifiers outside their syntactic positions):**
  - `req` and `ens` mark preconditions and postconditions on function or extern headers or at the start of the body. `inv` marks loop invariants on `while` and `for`. You can also use all three as variable, parameter, struct field, enum payload, function, and method names.
  - `use` introduces a scoped binding in `use x = expr` and exposes parameter fields in `f(use p Point)`. In a parameter list, `use S` still names a parameter `S` of default type `uint`. Write `use: Point` for a parameter named `use`.
  - `pkg` marks package visibility before a top-level declaration or a struct field. It remains an ordinary identifier elsewhere, including `pkg(...)`, `pkg.method(...)` and typed constants named `pkg`. Use `mmio` as an effect name in a `uses` list.
  - `with` opens a field scope in `with p` and standalone `with(p)`. Use `v = with(p)` for a call. Tight `with[i]` indexes the variable. Put a space before an array literal to open a scope, as in `with [p][0]`.
  - `move` introduces an owned closure before a parameter list and a body. Use `move || { ... }` or a colon followed by an inline or indented body. A `move` closure can take a scoped `Fn` parameter. Passing a `move` closure where a scoped `Fn` is required is rejected. Parenthesized `in` lists allow adjacent items, so `x in (1+move || { 2 }())` still has two items, `1+move` and `|| { 2 }()`. To use an owned closure there, parenthesize the closure itself, as in `x in ((move || { 2 })())`.
  - `arena` is a keyword immediately after `trust` in `trust arena { ... }` or `trust arena: stmt`. Elsewhere it is a normal identifier.
  - `max=` and `min=` are compound assignment operators when whitespace separates them from a preceding lvalue (`x max= y`). `max` and `min` remain normal identifiers everywhere else.
  - `ret` names the return value inside `ens` postconditions. Elsewhere it is a normal identifier.
  - `self` — implicit `*Type` receiver inside `Type.method(...)` bodies.
- **Keyword addition rule:** New language constructs MUST prefer contextual keywords or existing syntax before reserving any new global identifier.

## Reproducible Build Contract (`Stable v0.7+`)

- Run `python3 bench/repro_check.py --strict` to check the reproducible build guarantees in this checkout.
- **Bit-exact outputs:** `bench/repro_check.py` builds `aarch64`, `aarch64-linux`, `aarch64-raw`, `x86_64-linux`, `x86_64-windows`, `x86_64-raw`, `riscv64-linux`, `riscv64-raw`, `riscv32-raw`, `wasm32`, `wasm32-wasi` and `c11`. It checks output bytes across working directories and compares `bin/qq` with the host direct executable. The script also checks repeated builds of selected targets and selfhost builds for C11, AArch64 and Wasm. The host direct executable is `bin/qq-x64` on Linux x86-64 and `bin/qq-a64` elsewhere.
- **Zero environment leakage** — PE32+ binaries emit `TimeDateStamp == 0x00000000`. `bin/qq` and the host direct executable contain zero `/Users/` or `/tmp/` path strings (`strings` check enforced in `repro_check.py`). C11 output is identical for absolute and relative input paths.
- **Deterministic tooling outputs:** `qq check --json`, `qq test --json`, `qq check --fix --dry-run --json`, `qq x ... -b N`, `qq doc`, `qq verify --smt-dir`, and `qq sync` (`qq.lock`) emit byte-identical output across repeated runs and directories.

## Language & Standard Library Evolution Policy

- **Pre-1.0 (`0.x.y`, current):** `bin/qq`, Stage 0 `qqc`, and `std/` are versioned and pinned as a single unit. Additive JSON fields, new `std/` modules/functions, and new diagnostic codes may ship in any patch or minor release. Any breaking change to a `Stable v0.7+` machine protocol requires a minor version bump (`0.x+1.0`), a documented migration path, and simultaneous updates to both compilers and the verification suite in `bench/`.
- **Post-1.0 (`1.x.y`, planned):** Semantic versioning applies to the language syntax, `std/` public APIs, CLI flags, and machine JSON schemas. Deprecating any `Stable` CLI flag, JSON key, or `std/` signature requires at least two minor releases with deprecation warnings before removal. Protocol framing or breaking wire changes to `qq serve` or `--json` envelopes will require explicit version negotiation before activation.
