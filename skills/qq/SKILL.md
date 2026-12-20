---
name: qq
description: Write, inspect, verify, package, format, compile, and diff-test qq v0.8.0 code.
---
# qq v0.8.0
Use `bin/qq` (self-hosted compiler; Stage 0 `qqc` is the Rust bootstrap fallback). See `ai.txt` for full language quick-reference, `SPEC.md` for formal rules, and `qq explain E### [--json]` for offline diagnostic help.

## CLI & Agent Workflows
- `qq help CMD` lists flags; presets accept the same flags/files as their expansions, including `--json`.
- `qq c` (`check --compact`): add `--warn-leaks`, `--dead`, `--freestanding`, or `--stack-limit N`. `--fix` handles E104/E105 and E112 calls (`--dry-run --json` previews UTF-8 byte edits `{p,s}`; `--atomic` rechecks in memory before writing; `errors[].suggest` is never auto-applied).
- `qq t` (`test --fail-only`) and `qq d` (`test --diff --fail-only`, diffing backends vs `interp`): run tests only in requested root files (pass deps explicitly). Filter with `-k S` or `--affected Name`; under `--json`, child logs go to stderr.
- `qq v` (`verify --brief`), `qq safety --json` (`trust`/`trust arena`, typed `mem` ops incl. generics, `E131` hints, `proved`/`disproved`/`unknown`/`assumed` counts), `qq cost --json` (effects, frame/stack bytes, direct alloc/realloc sites per fn).
- `qq m` (`map --summary`), `qq s` (`sigs --no-deps --lines`, parse-only unless `--layout`), `qq x Name [-b N]` (`context --dense`, UTF-8 byte cap `N>=4`), `qq sym Name|T.m [--dense]`, `qq refs Name [--count]`, `qq impact Name [--tests] [--count] [--json]` (transitive static callers), `qq find "terms" --json` (top 5 public std sigs by word prefixes), `qq std [mod]`.
- `qq serve [files...]` reuses checked code across requests. Send one query per line (`c`, `safety`, `cost`, `s`, `x Name [-b N]`, `refs Name [--count]`, `impact Name [--tests] [--count]`, `find TERMS...`). Each reply is JSON. `find parse decimal` searches the SDK even if the project fails to compile. EOF exits.
- `qq fmt [--canon|--pretty|--dense] [--check|-w]`, `qq audit`, `qq doc`, `qq init <name>`, `qq lsp`, packages `qq get|add|rm|sync|tidy|list|pkg-verify|cache|info` (SHA-256 locks, `$QQ_CACHE` or `~/.qq/pkg`).
- `qq build -t native|aarch64|aarch64-linux|aarch64-raw|x86_64-linux|x86_64-windows|x86_64-raw|riscv64-linux|riscv64-raw|riscv32-raw|wasm32|web|dylib|so|c11 [--emit-header[=path]] [-O0..-O3] [--release] [--unchecked] [--freestanding] [--stack-limit N] [-o out]`; `qq run` / `qq test` also accept `-t interp` (`aarch64` emits signed Mach-O directly; `dylib`/`so` emits a shared library + optional C11/C++11 header without requiring `main()`; `native` uses clang; `web` emits browser WASM+JS).

## Syntax & Modern v0.8.0 Idioms
- 1 file = 1 module; public by default (`_name` private); peer & std auto-resolve (`mod.sym`), optional `import p [as a]`, `import m.*`, `import m: A, B`. Prelude preloads `Vec`, `Buf`.
- Types: `byte`(u8) `half`(u16) `word`(u32) `uint`(u64 default) `i8..i32` `int`(i64) `f32` `f64` `bool` `void` `str`(immut) `bytes`(mut) `[]T`(mut) `const []T`(read) `T[N]` `?T` `*T` `const *T` `(A,B)` `fn(A)R` `Fn(A)R` (stack closure `|x| x+1`), generics, tagged enums, structural `iface` (16B `{data,vtbl}`, `&x` coerces).
- Decls & syntax: `x=e` (`x T=e` fresh), `mut g=0`, `const K T[N]=[...]`/`T[_]` (untyped int/str `const` narrows in range), col-0 methods `T.m(x):` (fields bare; E114 blocks rebinding `self`/`for` vars), grouped types apply left (`a, b *T`), trailing constant defaults `scale(x, k=3) uint: x*k`, `Pt{=y x}` shorthand, L-to-R named args `f(b=g() a=h())`, `Box.Data(x)` inference, nested `Box<Pair<uint,int>>`. Unbraced `: a; b` fails E017; use `{ a; b }` or indent; `=`/`:=` may precede one indented expr.
- Iteration & matching: `for i..n`, `for _..n`, `for i in a..b`/`a..=b`, `for x in v` / `for i, x in v` (arrays, slices, `str`, `bytes`, `Vec`, `Buf`), `vec.zeros<T>(n)`. `match` supports exhaustive bools, ranges, strings, `.V`/`E.V(a,b)`, OR-patterns `a|b` binding identical name/type sets, and `_: {}`.
- Optionals & errors: `opt==none`/`!=none` (non-consuming), `opt ?? v`, `x=opt else return v|break|continue|tag|trap()|{...}`, `opt?`, guards `cond else tag|{...; return}`. Errors: `type E=a|b`, `E-b`, `!a|b`/`!f()`, `fail a`, handle via `?`, `catch`, `!tag:`, `_=f()`.
- Use `const []T` for read-only inputs that can overlap, as in `dot(xs,xs)`. Arrays and mutable slices work directly. `const []byte` also accepts `str`.
- Pass formatted literals to synchronous `str` parameters in `web.set_text(el,f"{n}%")`, `u.label(f"Count {n}")` or `puts(f"{v}")`. For a retained view, keep a named buffer alive and pass `.as_str()`. Use `b.push(f"k={v}")` to append in place.
- Compile-time reflection: `T.name`/`kind`/`size`/`align`/`field_count`/`variant_count`/`has_close` and `for i, f in T.fields:` (`f.name`/`offset`/`type`/`get(v)`/`ptr(v)`) with comptime `if`/`match` pruning.

## Safety, M3b Auto-Drop & Effects (No GC, No Lifetimes)
- **Automatic drop.** Owning locals, by-value arguments and binds drop in reverse order on exit. Skip redundant `.close()` and `use`. A custom `void T.close()` overrides recursive cleanup of fields, active payloads, `?T`, arrays and `Vec<Owning>` elements. Pending owners in `send(mk(),read()?)` unwind on early exit. Discarded `mk()` and fresh receivers in `mk().count()` drop after use.
- **Replace owners at the caller.** `x.buf=next()?` closes the old buffer only after success. `with &x` permits the same field write. If `*p=new()` gives E123, return the new owner instead. Bind `x=mk()` before taking a view into it.
- Bounds checks (trap 0x05) on slices/arrays/`Vec[i]`/`Buf[i]` stay ON in `--release` (`--unchecked` opts out); `req`/`ens`/`inv` strip in `--release`.
- Effects (`uses`): public fns pure by default (`mem alloc io net mmio panic sync`; `_` infers; `div` informative). `trust { ... }` masks `mem` only; `trust arena { ... }` marks arena views (`alloc`). `int->*T`, `int->enum`, `str->bytes`, raw pointer ops, and foreign opaque/ptr-owning field writes need `mem`/`trust`. With `x uint`, `b byte=x&255`, `x>>56`, or `x%256` narrow safely (E116 otherwise). Float->bool is nonzero (NaN true).
- Error codes (`SPEC.md` / `qq explain`): E020 nest/mono cap, E114 const, E116 type/narrow, E117 >1GiB, E122 escape, E123 UAF/move, E130 borrow (`mutation:{file,line,col}`), E131 leak hint, E132 alias, E133 non-null, E134 Send, E135 freestanding, E136 stack-limit.

## Builtins & Stdlib (54 Modules; `*` = 0 trust)
- Builtins: pure `crc32_u8/u32/u64`, `popcnt`, `clz`, `ctz`, `bswap32/64`, `umulh`; effectful `sys_random`(io mem, excluded on `x86_64-raw`), `sha256_block`(mem), `asm_u32`(mmio, const word). `sync.pool_new(n)?` owns a movable pool (`p.wait()`, `par.map(&p,...)`, auto-drains on exit); `json.push_f64(&buf, n)` round-trips finite floats; `str.fmt_u64(v, out)` writes into `out` (`>= str.digits10(v)` bytes).
- Core & data: bytes, cli*, csv*, fs, html*, io, json, json_ext*, kv* (WAL KV), log*, map (fixed/keyed/random), math, mem (Arena), os, par, path*, rand, regex*, regex_ext*, serde* (comptime JSON/bin), sort, str, sync, tar*, testing*, time*, toml*, url*, vec (zeros/at/retain/truncate).
- Crypto & compression: aead* (ChaCha20/XChaCha20-Poly1305), crypto (SHA256/HMAC/HKDF/B64), ed25519*, gzip, gzip_enc*, pq* (ML-KEM-768), sha3* (SHA3/SHAKE/Keccak256), sha512*, x25519* (X25519/X25519MLKEM768).
- Network, GPU & UI: async, gfx* (64B SdfRect/SDF/PPM), h2*, hpack*, http, http_wire*, metal (Apple Silicon Metal SDF GPU), net, png*, tls*, tls13*, tls_net* (PQ TLS1.3 over TCP), ui* (0-alloc immediate + ui.edit<T>), web (-t web DOM/WebGPU/Canvas2D), window (macOS AppKit+Metal, QQ_WINDOW_HEADLESS=1), ws* (WebSocket).
