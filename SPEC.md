# `qq` Language Specification (v0.6.5)

A minimal, statically-typed, BPE-token-efficient, agent-first systems programming language.

## Compilers & Targets
- **Primary compiler (`bin/qq`):** self-hosted in pure `qq` (`selfhost/src/`, 125 files, 42,560 LOC, max 500 lines/file). Emits 7 direct binary targets (zero `clang`/`ld`/`codesign`), portable C11/`native`, and a built-in reference interpreter:
  - **`aarch64`** (`aarch64-macos`) — direct PIE, ad-hoc SHA-256 signed macOS ARM64 Mach-O executable (`bin/qq-a64` self-hosts in 1.85 MiB)
  - **`aarch64-linux`** — direct static zero-libc Linux ARM64 ELF64 executable (raw `svc #0` syscalls)
  - **`x86_64-linux`** — direct static zero-libc Linux x86-64 ELF64 executable (raw `syscall`; self-hosts bit-for-bit identically to ARM64 under Blink)
  - **`x86_64-windows`** — direct standalone Windows x86-64 PE32+ console executable (`kernel32.dll`/`ws2_32.dll`; emits the full self-hosted compiler)
  - **`wasm32`** — direct binary WebAssembly `.wasm` (zero external tools; self-hosts `s2.wasm == s3.wasm` in 1.51 MiB)
  - **`aarch64-raw`** — flat freestanding raw ARM64 machine code (entry at offset 0)
  - **`x86_64-raw`** — flat freestanding raw x86-64 machine code (entry at offset 0)
  - **`native` / `c11`** — header-free strict-aliasing-safe C11 → `clang -O0..-O3` (macOS, Linux, Windows)
  - **`interp`** — sandboxed-by-default reference interpreter for differential verification (`qq d` / `qq test --diff`)
- **Stage 0 bootstrap seed (`target/release/qqc`):** minimal zero-crate Rust 2024 compiler (`src/`, 73 files, 24,660 LOC, max 500 lines/file) keeping `qq-ir` (`c11`/`native` + `interp`), `ir`, full safety/verify checks, and `init`/`sigs`; delegates `pkg` (incl. `info`), `fmt`, `doc`, `lsp`, `serve`, `verify`, `map`, `sym`, `refs`, `context`, `std`, and all `-t aarch64*`/`wasm32`/`x86_64*` `build`/`run` calls to `bin/qq` via canonicalized `current_exe()`.
- **Target gaps & caveats:** `asm_u32` is ARM64-only (clean compile error on `x86_64*`). On `x86_64*`, `print_f` is not yet implemented, DNS resolution supports numeric IPv4 and `localhost`, and `x86_64-windows` uses ANSI path/arg APIs and has been validated structurally + cross-built (not executed on a native Windows host). `wasm32` is single-threaded (threads/TCP/poll trap `0x1f`, 64-bit atomics are supported). `interp` implements **73/77** builtins and traps `0x1f` only on `thread_spawn`, `thread_join`, `cond_wait`, `asm_u32`, and `extern` FFI calls. AArch64 hardware `crc32*`/`sha256_block` dispatch cleanly via runtime feature checks (C11 guards `<arm_neon.h>`/`__ARM_FEATURE_CRC32`/`__ARM_FEATURE_SHA2` with scalar fallbacks).

## Core Design Principles
- **BPE-optimal ASCII syntax:** `selfhost/src/` is 42,560 LOC implementing all 7 direct backends, `c11`, `interp`, safety checker, verifier, package manager, formatter, autofixer, `qq serve` query daemon, and LSP. On `bench/suite.py`'s 7 programs, `qq` uses **28.0%** fewer `o200k_base` tokens than Rust and **67.0%** fewer than C (810 vs 1,125 vs 2,458). `qq --help` is **117** tokens.
- **1 file = 1 module, zero-import default:** Peer and `std/` modules auto-resolve `mod.sym` deterministically using scope-aware free-reference analysis (respecting local shadows so unused sibling modules are never loaded). Optional `import path/to/mod [as alias]`, wildcard `import mod.*`, and selective `import mod: A, B` (ambiguity on referenced collisions triggers `E118`). Lazy prelude exposes `Vec` and `Buf` without importing `std/vec` or `std/str` (zero overhead when unused or shadowed).
- **Default public, `_` private:** Top-level names starting with `_` are module-private (`E113`).
- **Flat methods:** `Type.method(...)` at column 0 — never nested inside `struct` or `enum` (methods work on both structs and enums). Inside a method, struct fields are directly in scope (`self` is `*Type`).
- **1 statement per line, 1-space canonical indent:** `qq fmt` supports `--pretty` (4-space), `--dense` (packed view), `--write`, and `--check`. Inline `{ ... }` blocks and single-statement `: stmt` are accepted; unbraced `: a; b` outside braces is rejected (`E017`).
- **Struct literals** keep positional order in `Pt{y x}`. A leading `=` selects whole-literal field shorthand, so `Pt{=y x}` means `Pt{y=y x=x}` and `Pt{=y x=x+1}` mixes bare names with explicit fields; `=field` is also accepted anywhere inside a struct literal (`Resp{status=s =raw headers=h}`, `Pt{=a =b =c}`). An empty shorthand or unnamed expression in shorthand mode raises `E018`. Reusing a field, including a collision with a positional field, raises `E108`.
- **Named arguments & const trailing defaults:** Named arguments bind by parameter name and evaluate once from left to right (`f(b=g() a=h())` evaluates `g` first); unknown or repeated slots raise `E121`. Direct calls to functions, methods, and generic functions/methods support const-only trailing default parameters (`f(a uint, b uint = 0, c bool = false)`), materialized at call sites with zero `fn`/`Fn` ABI overhead; defaults cannot be placed before required parameters (`E014`) and non-const defaults raise `E124`.
- **Order-independent top-level declarations.** No headers, no forward declarations, no macros, no implicit narrowing, explicit mutability through `const *T`.
- **Doc comments:** `/// ...` attaches to the following declaration for `qq doc` and `qq lsp` hover.

## Types
- **Unsigned:** `byte` (`u8`), `half` (`u16`), `word` (`u32`), `uint` (`u64`, `usize`, default for untyped params/fields)
- **Signed:** `i8`, `i16`, `i32`, `int` (`i64`, `isize`)
- **Floating-point:** `f32`, `f64` (IEEE-754). Casting a float to `bool` compares it with zero (`±0.0 -> false`, `NaN -> true`). Boolean and fieldless enum casts to float use their numeric values.
- **Other scalars & callables:** `bool`, `void`, `fn(A, B) R` (non-capturing function pointers; non-fallible, non-null in safe code), scoped capturing closures `Fn(A, B) R` (`|x| expr` / `|x, y| { ... }`, stack-allocated `{env, fn}` pair, non-escaping).
- **Slices & strings:** `str` (immutable `{ptr, len}` bytes), `bytes` (mutable `{ptr, len}` byte slice), `[]T`. String literals type as `str` and do not coerce to mutable `bytes` without `uses mem` or `trust`.
- **Pointers & arrays:** `*T`, `const *T`, `T[N]` (`N` is a literal or `const` name; max type/frame size 1 GiB, `E117`), `const K T[N] = [...]` and `const K T[_] = [...]` (immutable `.rodata` scalar arrays; coercing/slicing to mutable `bytes`/`[]T` is rejected with `E114`). Direct bounds-checked indexing and slicing work on slices, `Vec<T>`, and `Buf` (`v[i]`, `v[i] = x`, `v?[i]`, `&v[i]`, `v[lo..hi]`, `v[lo..=hi]`).
- **Tuples & optionals:** `(A, B)` tuples with positional `.0`/`.1` access and destructuring `a, b = pair()`. Optionals `?T` (`none`, auto-wrap, `if x = opt:`, `while opt as x:`, `opt ?? fallback`, `x = opt else tag/return/break/continue/fail`, `return opt else tag/fail/return/break/continue`, expression-position `(opt else tag)` / `f(opt else tag)` / `Pt{a = opt else tag}`, and `opt?` propagation inside `?R` functions).
- **Aggregates:** `struct`, `packed struct`, `enum` (plain 4-byte `u32` or tagged union with payload fields and methods), `iface` (16-byte `{data, vtbl}` structural dynamic-dispatch interface).
- **Generics:** Monomorphized `struct Vec<T>`, `enum Res<T, E>`, `Vec<T>.method(...)`, `fn<T>(...)` with zero runtime overhead and call-site type inference (depth capped at 64, total 8,192, mangled name 4,096 B, `E020`).
- **Type queries:** `Type.size`, `Type.align`, `sizeof(T)`, `alignof(T)` (on values, a struct field named `size` takes precedence).

## Declarations
```text
import std/str as s
import std/vec: Vec

PAGE_SIZE=4096
const MAGIC byte[_]=[0x7f,0x45,0x4c,0x46]
mut counter=0
extern strlen(p const *byte) uint uses mem req (p as uint) != 0

iface Writer:
 write(p const *byte, n uint) int uses io
 flush() uses io

type NetErr=badcert|dns|tcp|timeout|tls
type FastErr=NetErr-timeout

enum State: empty occupied dead
enum Val:
 nil
 num(int)
 pair(a uint, b uint)

struct Box<T>: val T
Box<T>.get() T: val

packed struct Elf64Hdr:
 ident byte[16]
 kind half
 machine half

/// Allocates one aligned page.
PageAlloc.alloc(pages uint = 1)!memory uses mem:
 if addr=free_head:
  free_head=load(addr as *uint)
  return addr
 aligned=(next+PAGE_SIZE-1)&-PAGE_SIZE
 aligned+PAGE_SIZE*pages<=end else memory
 next=aligned+PAGE_SIZE*pages
 aligned
```

- **Errors:** Structural error tags (deterministic non-zero 32-bit FNV-1a hash; `0` = ok). Prefix `!fn()` for inferred error set, suffix `!a|b` or `!Alias` for explicit, `A - b` for subtraction. Unhandled fallible calls are rejected (`E112`) unless handled with `?`, `catch`, inline `!tag:`, or discarded via `_ = ...`. Consumed `catch` arms must yield a compatible type or diverge.
- **Effects (`uses ...`):** Unified bitmask: `mem`, `alloc`, `io`, `net`, `mmio`, `panic`, `sync` (enforced on public functions and `iface` methods), plus `div` (tracked informatively). Private `_` functions auto-infer effects; `test` blocks allow all. Function pointers `fn(...)` charge callee effects at capture site.
- **Structural interfaces (`iface`):** Go-style structural satisfaction with zero `impl` boilerplate. Boxing checks that concrete enforced effects are a subset of the interface method's effects. Mutable `*S` coerces automatically (`const *S` cannot be boxed into mutable interfaces). Vtables are populated inside `init_fn` with zero relocations.
- **Contracts, invariants, & FFI axioms:** Contextual keywords `req <bool>`, `ens <bool>` (using `ret`), and loop `inv <bool>` (`trap 0x06`) are recognized in header/leading-body clause positions while remaining freely usable as variable, parameter, field, enum-payload, function, and method identifiers. Optional `req`/`ens` FFI axioms on `extern` are `assumed`. Contracts are checked at runtime in debug/test unless statically proved by `qq verify`, and stripped in `--release`. In `--release`, bounds-check elision does **not** assume unproved `req` predicates.
- **Memory safety (no GC, no `'a` lifetimes):**
  - Bounds checks (`trap 0x05`) on slices, fixed arrays, `Vec[i]`, and `Buf[i]` stay **ON even in `--release`** unless statically proved safe by Pentagons+`tnum`; pass `--unchecked` to strip them. Allocation sizes `> PTRDIFF_MAX` trap `0x12`.
  - **Encapsulated `trust`:** narrow `trust { ... }` / `trust: stmt` masks `Effects::MEM` only and is surfaced in `sigs` as `[trust]` (`"trust":true`). Contextual `trust arena { ... }` marks bump-arena allocation returns (`[trust arena]`, `"arena":true`, requires `uses alloc`) whose borrows stay live across further arena allocations and are invalidated on `reset()`/`close()` or non-arena mutations.
  - **Strict `mem` & cast whitelist:** single-element `*p` dereference is safe; raw pointer indexing, `+`/`-`/`+=`/`-=`/`++`/`--`, `.ptr` field access, `load`/`store`/`memcpy`/`memzero`, and `alloc`/`realloc`/`free` require `uses mem` (bitwise/mul/div/shift/unary ops on `*T` are `E116`). Safe `as` casts are strictly whitelisted (`T -> T`, numeric/bool/char scalars & plain `enum -> scalar`, `bytes`/`str`/`[]byte`/`byte[N] -> str`, non-const `byte[N]`/`[]byte -> bytes`, `bytes -> []byte`, non-const `T[N]`/`[]T -> []T`, `*T -> const *T`, `*T -> integer`, `T -> ?T`, `*S -> iface`); `int -> *T`, `int -> enum`, `str -> bytes`, `bytes(str)`, and mismatched slice/pointer/aggregate casts require `uses mem`.
  - **Foreign `std` struct gating:** trusted `std/` modules protect structs holding direct `*T` fields plus `sync.{Mutex,Cond,Thread,WaitGroup,Pool,Atomic,SpinLock}`, `net.{TcpStream,TcpListener,Poller}`, and `http.{Req,Resp}`: reading non-pointer fields is allowed, while field writes, non-const `&field`, and non-empty literals require `uses mem` (`E105`). `sync.{Mutex,Cond,Thread}` and `net.{TcpStream,TcpListener,Poller}` also reject empty `{}` literals and uninitialized variables without `uses mem`.
  - **Diagnostics (579/579 strict parity across Stage 0 and `bin/qq`, with two-phase borrow reservations & field-sensitive sibling borrows):** `E014` default-arg ordering; `E017` unbraced `: a; b` outside `{ ... }`; `E018` invalid struct shorthand; `E020` parser nesting (`512`) or mono depth (`64`) limit; `E102` unknown type; `E104` undeclared error(s); `E105` undeclared effect(s); `E107`/`E108`/`E109` undefined type/symbol/method or duplicate field (with one-edit JSON `suggest` spans); `E110` non-callable; `E111` arity; `E112` unhandled fallible; `E113` private; `E114` immutable/`const` violation; `E116` type/range/mixed-sign/return/missing-return mismatch; `E117` size `> 1 GiB` or recursive value cycle; `E118` ambiguous wildcard import; `E121` unknown or duplicate named argument; `E122` dangling escape (incl. `Fn` closures); `E123` UAF/double-close/affine move; `E124` non-const expression (incl. `asm_u32` and defaults); `E130` borrow/iterator invalidation (field-sensitive); `E131` leak warning (`--warn-leaks`); `E132` aliasing XOR mutability (with narrow two-phase reservations); `E133` non-null `*T`/`iface`/`fn` uninitialized; `E134` non-`Send` `Chan<T>` (recursive); `E135` `--freestanding` violation; `E136` `--stack-limit <bytes>` violation.

## Statements & Expressions
- **Literals:** `1_000_000`, `0xff_00`, `0b1010`, `0o755`, `3.14`, `1e-6`, `'a'`, `'\n'`, `'\0'`, `"\x7fELF"`, `r"raw\str"`, compile-time `f"hi {name} {n:x} {x:.2}"` (supports `:x`, `:X`, `:b`, `:o`, `:0Nd`, `:Nd`, `:.Nf`; `buf.push(f"...")` fuses directly into `buf` with zero intermediate heap allocation on non-aliasing writes), `[1, 2, 3]`, `(a, b)`, `Struct{a=1 b=2}`, `Pt{=y x}`, `mod.Struct{...}`, `{a=1}`.
- **Bind / assign:** `x = expr` binds on first use or assigns thereafter. `a, b = pair()`, `x T = expr`, `buf byte[N]`, `x++`, `x--`, `+=`, `-=`, `*=`, `/=`, `%=`, `&=`, `|=`, `^=`, `<<=`, `>>=`, `max=`, `min=`, `??=`.
- **Guards:** `cond else tag`, `cond else return expr`, `cond else break`, `cond else continue`, `return opt else <tag|fail|return|break|continue>`, and expression-position `opt else <tag|fail|return|break|continue>`.
- **Control flow:** `if`/`elif`/`else` (statement and expression), `if x = expr:`, `while cond:`, `while expr as x:`, `for i..n:`, `for i in a..b:`, `for i in a..=b:`, `for b in s:` (slices, `str`, `Vec<T>`, `Buf`), `for i, b in s if cond:`, `match x:` (statement and expression; `_`, ints incl. `-1`, inclusive ranges `a..=b`, chars, strings, variants `.v`/`E.v`/`v(a, b)`, `_: {}` empty blocks and `: { stmts }` arm blocks, and OR-patterns `a|b`: alternative patterns with bindings are allowed whenever every alternative binds the exact same set of names with matching types in any order with no duplicate names within an alternative; wildcards `_` may differ across alternatives), `break`, `continue`, `return [expr]`.
- **Scoped cleanup:** `defer stmt` / `defer: ...`, `use x = expr` (auto-calls `x.close()` on every exit path, including recursive container drop for owning `Vec`/`Buf`), `with expr` (scoped implicit field access), `trust { ... }`, `trust arena { ... }`.
- **Operators:** Wrapping two's-complement `+ - *`, trapping integer `/` `%` (`0x10` on div-by-zero; `INT64_MIN / -1` wraps to `INT64_MIN`, `%` to `0`), masked 64-bit shifts `<< >>` (`& 63`), chained comparisons `lo <= x <= hi`, `x in 1, 2`, checked indexing `s?[i] -> ?T`, slicing `s[a..b]` / `s[a..=b]`.

## Builtins & Runtime
- **Memory (`mem` / `alloc`):** `load(ptr)`, `store(ptr, val)`, `memzero(ptr, len)`, `memcpy(dst, src, len)` (`mem`); `alloc(n) *byte`, `realloc(p, n) *byte`, `free(p)` (`alloc mem`).
- **I/O & OS (`io`):** `puts(s)`, `eputs(s)`, `print_u(x)`, `print_i(x)`, `print_f(x)`, `open_fd(path, flags, mode) int`, `read_fd(fd, buf, n) int` (`io mem`), `write_fd(fd, buf, n) int` (`io mem`), `close_fd(fd) int`, `file_size(fd) int`, `file_exists(path) bool`, `remove_file(path) int`, `mkdir(path) int`, `chmod_exec(path) int`, `sys_path_kind(path) int`, `sys_read_dir(path) ?str` (`io alloc`), `sys_rename(a, b) int`, `sys_rmdir(path) int`, `sys_realpath(path) ?str` (`io alloc`), `sys_getpid() uint`, `args_len() uint`, `arg(i) str`, `getenv(name) ?str`, `run_proc(ptrs, lens, argc) int` (`io mem`), `clock_ns() uint`, `cpu_count() uint`, `exit(code)`.
- **Concurrency (`sync` / `mem` / `alloc`):** `atomic_load`, `atomic_store`, `atomic_add`, `atomic_sub`, `atomic_xchg`, `atomic_cas` (`sync mem`, 64-bit seq_cst; `cas` returns previous value); `sleep_ns(uint)` (`sync`); `thread_spawn(fn(uint), uint) uint` (`sync mem`), `thread_join(uint) int` (`sync mem`), `mutex_new/free` & `cond_new/free` (`alloc sync mem`), `mutex_lock/unlock` & `cond_wait/signal/broadcast` (`sync mem`).
- **Networking (`net`):** `tcp_listen(host str, port uint) int`, `tcp_local_port(fd int) int`, `tcp_accept(fd int) int`, `tcp_connect(host str, port uint) int`, `fd_set_nonblock(fd int, nb bool) int`, `poll_fds(fds *int, ev *uint, rev *uint, count uint, timeout_ms int) int` (`net mem`).
- **ISA, crypto & kernel builtins:** `crc32_u8`, `crc32_u32`, `crc32_u64` (IEEE 802.3), `popcnt`, `clz`, `ctz`, `bswap32`, `bswap64`, `umulh(a uint, b uint) uint` (pure & const-foldable high 64 bits of unsigned 128-bit product); `sys_random(buf *byte, n uint) int` (`io mem`); `sha256_block(st *word, blk const *byte)` (`mem`, FIPS 180-4, allowed under `--freestanding`); `asm_u32(const word)` (`mmio`, literal ARM64 instruction word, ARM64-only).
- **Misc:** `assert(cond)`, `trap()`, `align_up(x, a)`, `sizeof(T)`, `alignof(T)`, whitelisted casts `T(x)` / `x as T`.

## Ecosystem & Package Manager
- **Agent-first CLI presets & persistent query daemon (`bin/qq`):** `c` (`check --compact`), `t` (`test --fail-only`), `d` (`test --diff --fail-only`), `s` (`sigs --no-deps --lines`), `m` (`map --summary`), `x` (`context --dense`, supports `-b/--bytes N` UTF-8 byte cap, min 4, non-`--json`), `v` (`verify --brief`), and `qq serve` (persistent warm incremental JSON-RPC query session for sub-millisecond `c`/`s`/`x`/`m`). Machine-applicable repairs: `qq check --fix --dry-run --json` emits descending half-open UTF-8 byte edits; `qq check --fix --atomic` runs in-memory preflight and best-effort multi-file rollback.
- **`qq.toml` & `qq.lock`:** Global content-addressed SHA-256 cache (`$QQ_CACHE` or `~/.qq/pkg/sha256/<hash>/`, zero per-project dependency folders). Supports `path`, `git` (`url`, `rev`; `protocol.ext.allow=never`), and static sparse index registries (`$QQ_REGISTRY`, `file://` or `https://`). Every `qq.lock` entry pins a canonical tree SHA-256 and parser-audited whole-package `uses` + `trust` summary; imports re-verify cached trees before loading.
- **Package commands:** `qq get|add`, `qq rm`, `qq sync`, `qq tidy`, `qq list [--json]`, `qq pkg-verify [--json]`, `qq info [--json]`, `qq cache [path|ls|clean]`.
- **Standard library (`std/`, 34 modules, 10,456 LOC, max 500L):** `async`, `bytes`, `cli`, `crypto` (FIPS 180-4 SHA-256 via `sha256_block`, RFC 2104 HMAC-SHA256, RFC 5869 HKDF-SHA256, RFC 4648 Base64, hex, `ct_eq`, `ct_zero`), `fs` (atomic temp+rename writes, NUL-safe paths), `gzip` + `gzip_enc` (RFC 1951/1952 DEFLATE+gzip decoder & encoder, CRC-32 via `crc32*`), `h2` (HTTP/2 framing + pseudo-header/header ordering), `hpack` (RFC 7541 §4.2), `http` (RFC 9112 parser/client), `io`, `json` + `json_ext` (strict RFC 8259, exact IEEE-754 decimal parse & shortest round-trip format via `umulh`), `log`, `map` (`StrMap`/`U64Map`, aligned 8B SwissTable `h2` with 128-bit `umulh` fold, unkeyed default + opt-in `new_keyed`), `math` (pure-`qq` IEEE-754 `<= 1 ULP` transcendentals), `mem` (`Arena` with `Arena.dup` `[trust arena]`), `net`, `os`, `par` (parallel combinators), `path`, `rand` (xoshiro256**, unbiased 128-bit Lemire `below` via `umulh`, OS CSPRNG via `sys_random`), `regex` + `regex_ext` (prefilter + stack PikeVM & 64-state bitmask NFA), `sort` (10-bit Ska Sort + L1 counting sort + 4×-unrolled introsort), `str` (RFC 3629 UTF-8, mirrored Two-Way `find`/`rfind`, `clz` decimal-pair formatting, `Buf`), `sync` (`Atomic`, `SpinLock`, `Mutex`, `LockGuard<T>`, `Cond`, `WaitGroup`, `Thread`, Vyukov MPMC `Chan<T>`, `Pool`, `par_for`), `tar` (USTAR+PAX reader & `tar.Writer`), `testing`, `time`, `tls` (RFC 8446 record/handshake parsers + custom JA3/JA4/ClientHello hooks), `toml` (TOML 1.0, 0 `trust`), `url`, `vec` (`Vec<T>`).
- **Tooling:** `qq -V|--version|version`, `qq init <name>`, `qq check|c [--json|--compact] [--fix] [--dry-run] [--atomic] [--dead] [--warn-leaks] [--freestanding] [--stack-limit N] [--timings]`, `qq sigs|s [--json] [--no-deps] [--no-std] [--layout] [--lines]`, `qq sym <Name> [--dense] [--json]`, `qq refs <Name>`, `qq context|x <Name> [--dense] [-b|--bytes N]`, `qq map|m [--json] [--summary] [--no-edges] [--dead] [-m|--module m] [--no-verify] [--lines]`, `qq verify|v [--json|--brief] [--no-tests] [--smt-dir dir]`, `qq doc [--no-deps] [-o]`, `qq fmt [--pretty|--dense|-w|--write|--check]`, `qq std [mod]`, `qq audit`, `qq serve`, `qqc ir` (Stage 0 only), `qq build [--timings] [--release] [--unchecked] [--freestanding] [--stack-limit N] [--warn-leaks]`, `qq run [--release] [--unchecked] [--freestanding] [--stack-limit N] [--warn-leaks] [-- args...]`, `qq test|t|d [--diff] [--json] [--fail-only] [-k substr]` (runs only tests declared in the directly requested root files; `-k` filters before test-driver generation), `qq lsp`.

## Trusted Base & Threat Model
- `qq verify` proves absence of trapped `bounds`, `div0`, `ens`, `assert`, and `inv` obligations over `qq-ir` semantics using Pentagons + `tnum` (and optional external `QF_BV` SMT solvers). It does **not** prove hardware/OS/kernel correctness, full functional equivalence of the backends (tested differentially via `qq d` and 6-path `diff_fuzz.py`), heap exhaustion freedom, constant-time execution, or termination. No `z3`/`cvc5` solver is bundled; proof certificates are SHA-256 digests rather than proof-carrying objects.
- `--stack-limit <bytes>` (`E136`) sums aligned static stack frames across `__qq_init`, `req`/`ens`/`inv`, `use` `close()`, and call chains; it rejects recursion cycles and indirect `fn`/`iface` calls, while `extern` and builtin frames contribute `0` bytes.
- `--release` skips `req` assumptions during bounds-check elision and strips remaining unproved `req`/`ens`/`inv` checks; **bounds checks (`0x05`) stay ON unless `--unchecked` is passed**.
- Lifetime-free safety uses single-function flow plus fixed-size 16×16 interprocedural summaries; it does not provide full Polonius/RustBelt separation-logic proofs. `extern` `req`/`ens` clauses are trusted axioms (`assumed`).
- Function pointers `fn(...)` reject fallible functions at creation and charge callee effects at capture site (`iface` methods enforce `uses ...` effects).
- Functions declaring `uses mem` or narrow `trust` blocks form the audited unsafe TCB. `std/map.qq` defaults to unkeyed hashing for throughput; use `new_keyed` for untrusted adversarial keys. `interp` implements 73/77 builtins and traps `0x1f` only on `thread_spawn`/`thread_join`/`cond_wait`/`asm_u32`/`extern`.
- Package cache verification (`qq.lock` SHA-256) defends against tampering of cached trees; initial unpinned registry fetches trust the registry at resolution time (TOFU), after which the digest is locked. Neither compiler nor stdlib has undergone a formal third-party security audit.
