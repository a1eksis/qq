---
name: qq
description: Write, inspect, verify, package, format, compile, and diff-test qq v0.8.5 code.
---
# qq v0.8.5
Use self-hosted `qq` with matching `std/`. For bootstrap see `CONTRIBUTING.md`. After installation run `export PATH="$PWD/bin:$PATH"` at the repo root. See `ai.txt` for syntax, `SPEC.md` for rules and `qq explain E130 --json` for offline diagnostics.

## CLI & Agent Workflows
- `qq help CMD` lists flags.
- `qq c --json FILE` (`c` = `check --compact`) exits 0 on success, 1 on errors, 2 on misuse. Add `--warn-leaks`, `--dead`, `--freestanding` or `--stack-limit N`.
- `--fix --dry-run --json` previews one pass in `edits[]` (`p` spans UTF-8 bytes, `s` replaces them). Errors still exit 1. `--fix --atomic` writes after a clean recheck. Plain `--fix` can write partial repairs (E104/E105/E112, E116 named buffer equality). Review `errors[].suggest` manually.
- `qq t` (`test --fail-only`) and `qq d` (`test --diff --fail-only`) run tests in explicit files or the manifest entry. Include imports to test them. Assert values since `--diff` checks backend success. Filter by `-k S` or `--affected Name` (one root). `qq test -t interp --json` shows skips and sends child logs to stderr.
- `qq v --json` (`verify --brief`) reports `unknown`. For `qq safety --json`, inspect `unresolved_obligations` and `assumed` even on success. `root_unsafe_blocks` and `root_uses_mem` exclude imports. `qq cost --json` reports inferred effects, frame/stack estimates and direct alloc/realloc sites.
- `qq s --json` (`sigs --no-deps --lines --json`) lists root declarations and `params[].default` where supplied. `--pub` hides private helpers. `--layout` also hides them and type-checks.
- `qq s`, `qq x Name [-b N|--json]` (dense context, N≥4 UTF-8 bytes), `qq sym Name|T.m [--dense]` and `qq refs Name [--count]` work with type errors. Use `qq m` for map counts, `qq impact Name [--tests] [--count] [--json]` for transitive callers and `qq ownership T.m --json` for possible sources and mutations.
- `qq serve [files...]` reuses unchanged code. Send one UTF-8 line (≤4096 bytes before LF) per JSON reply. `s` returns signature text in `out`. See `qq help serve`. EOF exits.
- `qq fmt [--canon|--pretty|--dense] FILE` prints source. `-w` writes changes. `--check` lists files needing changes and exits 1 if any differ.
- `qq audit`, `qq doc`, `qq init <name>`, `qq lsp`, packages `qq get|add|rm|sync|tidy|list|pkg-verify|cache|info` (SHA-256 locks, `$QQ_CACHE` or `~/.qq/pkg`).
- `qq build -t native|aarch64|aarch64-linux|aarch64-raw|x86_64-linux|x86_64-windows|x86_64-raw|riscv64-linux|riscv64-raw|riscv32-raw|wasm32|web|dylib|so|staticlib|dll|c11 [--emit-header[=path]] [--emit-def[=path]] [-O0..-O3] [--release] [--unchecked] [--freestanding] [--stack-limit N] [-o out]`. `native` uses clang, `aarch64` emits signed Mach-O and `web` emits browser WASM+JS. `dylib`/`so`/`staticlib`/`dll` emit C-ABI libraries with optional C11/C++11 headers and Windows `.def` files without `main()`. `qq run` and `qq test` accept `-t native|aarch64|wasm32|web|interp`. Node.js runs `wasm32` and `web`.

## Syntax & Modern v0.8.5 Idioms
- 1 file = 1 module; public by default (`_name` private); peer & std auto-resolve (`mod.sym`), optional `import p [as a]`, `import m.*`, `import m: A, B`. Prelude preloads `Vec`, `Buf`.
- Types: `byte`(u8) `half`(u16) `word`(u32) `uint`(u64 default) `i8..i32` `int`(i64) `f32` `f64` `bool` `void` `str`(immut) `bytes`(mut) `[]T`(mut) `const []T`(read) `T[N]` `?T` `*T` `const *T` `(A,B)` `fn(A)R` `Fn(A)R` (stack closure `|x| x+1`), generics, tagged enums, structural `iface` (16B `{data,vtbl}`, `&x` coerces).
- Decls & syntax: `x=e` (`x T=e` fresh), `mut g=0`, `const K T[N]=[...]`/`T[_]` (untyped int/str `const` narrows in range), col-0 methods `T.m(x):` (fields bare; E114 blocks rebinding `self`/`for` vars), grouped types apply left (`a, b *T`), trailing constant defaults `scale(x, k=3) uint: x*k`, `Pt{=y x}` shorthand, L-to-R named args `f(b=g() a=h())`, `Box.Data(x)` inference, nested `Box<Pair<uint,int>>`. Unbraced `: a; b` fails E017; use `{ a; b }` or indent; `=`/`:=` may precede one indented expr.
- Iteration & matching: `for i..n`, `for _..n`, `for i in a..b`/`a..=b`, `for x in v` / `for i, x in v` (arrays, slices, `str`, `bytes`, `Vec`, `Buf`), `vec.zeros<T>(n)`. `match` supports exhaustive bools, ranges, strings, `.V`/`E.V(a,b)`, OR-patterns `a|b` binding identical name/type sets, and `_: {}`.
- Optionals & errors: `opt==none`/`!=none` (non-consuming), `opt ?? v`, `x=opt else return v|break|continue|tag|trap()|{...}`, `opt?`, guards `cond else tag|{...; return}`. Errors: `type E=a|b`, `E-b`, `!a|b`/`!f()`, `fail a`, handle via `?`, `catch { a|b: ... }`, `!a|b:`, `_=f()`.
- Use `const []T` for read-only inputs that can overlap, as in `dot(xs,xs)`. Arrays and mutable slices work directly. `const []byte` also accepts `str`. For disjoint writes, split an array or slice of integers, floats or booleans at a stable `uint` and pass `a[..m],a[m..]` inline or as locals to a non-retaining free function.
- Pass formatted literals to synchronous `str` parameters in `web.set_text(el,f"{n}%")`, `u.label(f"Count {n}")` or `puts(f"{v}")`. For a retained view, keep a named buffer alive and pass `.as_str()`. Use `b.push(f"k={v}")` to append in place.
- Compile-time reflection: `T.name`/`kind`/`size`/`align`/`field_count`/`variant_count`/`has_close` and `for i, f in T.fields:` (`f.name`/`offset`/`type`/`get(v)`/`ptr(v)`) with comptime `if`/`match` pruning.

## Safety, M3b Auto-Drop & Effects (No GC, No Lifetimes)
- **Automatic drop.** Owners drop in reverse order on exit, including by-value arguments and bindings. Skip redundant `.close()` and `use`. An infallible `T.close()` returning `void` takes over field cleanup. Otherwise cleanup recurses through fields, active payloads, arrays and `Vec` elements. Pending owners in `send(mk(),read()?)` unwind on early exit. Discarded `mk()` and fresh receivers in `mk().count()` drop after use.
- **Replace owners at the caller.** `x.buf=next()?` closes the old buffer only after success. `with &x` permits the same field write. If `*p=new()` gives E123, return the new owner instead. Bind `x=mk()` before taking a view into it.
- Bounds checks (trap 0x05) on slices/arrays/`Vec[i]`/`Buf[i]` stay ON in `--release` (`--unchecked` opts out); `req`/`ens`/`inv` strip in `--release`.
- **Effects.** Public functions and `iface` methods declare `uses mem alloc io net mmio panic sync` as needed. Private `_name` functions infer effects. Callers still inherit them. `div` is informational. `trust` masks `mem` only. `trust arena` tracks arena views (`alloc`). Raw pointer operations, integer-to-pointer or enum casts, `str` to `bytes` and protected foreign field writes need `mem` or `trust`. For `x uint`, `b byte=x&255`, `x>>56` or `x%256` narrow safely. Float to bool tests nonzero, including NaN.
- Error codes (`SPEC.md` / `qq explain`): E020 nest/mono cap, E114 const, E116 type/narrow, E117 >1GiB, E122 escape, E123 UAF/move, E130 borrow (`mutation:{file,line,col}`), E131 leak hint, E132 alias, E133 non-null, E134 Send, E135 freestanding, E136 stack-limit.

## Builtins and standard library
- Pure builtins include `crc32_u8/u32/u64`, `popcnt`, `clz`, `ctz`, `bswap32/64` and `umulh`. Check effects before using `sys_random` (`io mem`, unavailable on `x86_64-raw`), `sha256_block` (`mem`) or `asm_u32` (`mmio`, constant word).
- List modules with `qq std --json`, inspect `qq std bytes` or search with `qq find Reader.take --json` (up to five public declarations by word prefix). See the task index in `ai.txt` and check operations with `qq safety --json std/bytes.qq`.
- For binary input, `r=bytes.reader(input)`, `tag=r.take(2)?`, `n=r.u16_be()?` and `body=r.take(n)?` keep both views live. Try `qq ownership Reader.take --json std/bytes` or see `examples/frames.qq` in the source checkout. For decimal output, `str.fmt_u64(v,out)` needs `str.digits10(v)` bytes.
