---
name: qq
description: Write, inspect, verify, package, format, compile, and diff-test qq v0.8.7 code.
---
# qq v0.8.7
Use self-hosted `qq` and matching `std/`. Bootstrap via `CONTRIBUTING.md`. After install run `export PATH="$PWD/bin:$PATH"` at repo root. Syntax in `ai.txt`, rules in `SPEC.md`, offline diagnostics via `qq explain E130 --json`.

## CLI
- Test the starter with `qq init demo && cd demo && qq d && qq run -- hello`. `qq help CMD` uses stderr.
- `qq c --json FILE` (`check --compact`) exits 0 clean, 1 errors, 2 misuse. Add `--warn-leaks`, `--dead`, `--freestanding` or `--stack-limit N`.
- `--fix --dry-run --json` previews `edits[]` (`p` UTF-8 byte span, `s` replacement). Errors still exit 1. `--fix --atomic` writes after clean recheck. Plain `--fix` can partially repair E017 (redundant block colon), E104/E105/E112 and E116 (named buffer equality). Review `errors[].suggest`.
- `qq t` (`test --fail-only`) and `qq d` (adds `--diff`) test explicit files or the manifest entry. List imported files to test them. Assert values since `--diff` checks backend success. Filter by `-k S` or `--affected Name` (one root). `qq test -t interp --json` shows skips and sends child logs to stderr.
- `qq v --json` (`verify --brief`) reports `unknown`. Even on success inspect `qq safety --json` for `unresolved_obligations` and `assumed`. `root_unsafe_blocks` and `root_uses_mem` exclude imports. `qq cost --json` lists inferred effects, frame/stack estimates and direct alloc/realloc sites.
- `qq s --json` (`sigs --no-deps --lines --json`) lists root declarations and optional `params[].default`. Both `--pub` and `--layout` hide private helpers. `--layout` type-checks.
- With type errors use `qq s`, `qq x Name [-b N|--json]` (dense context, N≥4 UTF-8 bytes), `qq sym Name|T.m [--dense]` or `qq refs Name [--count]`. `qq m` summarizes modules. `qq impact Name [--tests] [--count] [--json]` lists transitive callers. `qq ownership T.m --json` reports `return_from`, `may_mutate` and optional `may_store` for non-generic code.
- `qq serve [files...]` reuses unchanged code. One JSON reply per UTF-8 line (≤4096 bytes before LF) until EOF. `s` returns text in `out`. See `qq help serve`.
- `qq fmt [--canon|--pretty|--dense] FILE` prints. `-w` writes. `--check` lists changed files and exits 1 if any differ.
- `qq audit`, `qq doc`, `qq lsp`, packages `qq get|add|rm|sync|tidy|list|pkg-verify|cache|info` (SHA-256 locks, `$QQ_CACHE` or `~/.qq/pkg`).
- `qq build -t native|aarch64|aarch64-linux|aarch64-raw|x86_64-linux|x86_64-windows|x86_64-raw|riscv64-linux|riscv64-raw|riscv32-raw|wasm32|web|dylib|so|staticlib|dll|c11 [--emit-header[=path]] [--emit-def[=path]] [-O0..-O3] [--release] [--unchecked] [--freestanding] [--stack-limit N] [-o out]`. `native` uses clang, `aarch64` emits signed Mach-O and `web` emits browser WASM+JS. `dylib`/`so`/`staticlib`/`dll` emit C-ABI libraries without `main()`. All four accept `--emit-header` for C11/C++11 headers. Only `-t dll` accepts `--emit-def`. `qq run` and `qq test` accept `-t native|aarch64|wasm32|web|interp`. Node.js runs `wasm32` and `web`.

## Syntax
- One file/module. Public unless `_name`. `mod.sym` resolves peers and std. Optional `import p [as a]`, `import m.*`, `import m: A, B`. Prelude includes `Vec`, `Buf`.
- `byte half word uint` (u8/16/32/64, default uint), `i8 i16 i32 int` (int=i64), `f32 f64 bool void`, immutable `str`, mutable `bytes` and `[]T`, read-only `const []T`, `T[N] ?T *T const *T (A,B) fn(A)R Fn(A)R` (stack closure `|x|x+1`), generics, tagged enums, structural `iface` (16B `{data,vtbl}`, `&x` coerces).
- `x=e` (`x T=e` fresh), `mut g=0`, `const K T[N]=[...]` or `T[_]`, untyped integer constants narrow in range. Column 0 methods `T.m(x):` (bare fields, E114 rebinding `self` or loop vars). Types group left `a,b *T`. Trailing defaults `scale(x,k=3) uint: x*k` must be constant. Shorthand `Pt{=y x}`. Named `f(b=g() a=h())` runs left to right. `Box.Data(x)` infers types. `Box<Pair<uint,int>>` works. E017 on `: a; b` needs `{ a; b }` or indent. `=` or `:=` may precede one indented expression.
- `f(use: Pt)` names the parameter `use`. `f(use p Pt)` and standalone `with(p)` expose fields. Call via `r=with(p)`. `with[i]` indexes a variable. In match arms write `{with,n}` for a record.
- `for i..n`, `for i..=n`, `for _..n`, `for i in a..b` or `a..=b`, `for x in v` or `for i,x in v` (arrays, slices, `str`, `bytes`, `Vec`, `Buf`). Filter either form with `if`, e.g. `for i..n if i>0: sum+=n/i`. `vec.zeros<T>(n)` zero-fills. `match` accepts exhaustive bools, ranges, strings, `.V` or `E.V(a,b)`, `a|b` binding the same names and types, and `_: {}`.
- Non-consuming `opt==none` and `opt!=none`, `opt ?? v`, `x=opt else return v|break|continue|tag|trap()|{...}`, `opt?`. Guards `cond else tag`, `cond else {...; return}`. Errors `type E=a|b`, `E-b`, `!a|b`, `!f()`, `fail a`. Handle via `?`, `catch { a|b: ... }`, `!a|b:`, `_=f()`.
- `const []T` accepts overlapping reads like `dot(xs,xs)`, arrays and mutable slices. `const []byte` accepts `str`. For disjoint writes pass `a[..m],a[m..]` or `a[..i],a[i..j],a[j..]` inline or named to a non-retaining free function. Use an integer, float or bool array or slice and stable `uint` bounds. `counter.mix(a[..m],a[m..])` works with exactly two explicit arguments and an independent, non-owning local record of scalars when the method retains no inputs and uses no `mem` or `trust`.
- Pass f-strings to direct non-retaining `str` calls like `web.set_text(el,f"{n}%")`, `u.label(f"Count {n}")`, `puts(f"{v}")`. For retained views or E116 keep a named buffer alive and pass `.as_str()`. Append in place with `b.push(f"k={v:04x}")`.
- Reflection uses `T.name`, `T.kind`, `T.size`, `T.align`, `T.field_count`, `T.variant_count`, `T.has_close` and `for i,f in T.fields:` (`f.name`, `f.offset`, `f.type`, `f.get(v)`, `f.ptr(v)`). Comptime `if` and `match` prune branches.

## Ownership and effects (no GC or lifetime annotations)
- Owners drop in reverse order on exit, including by-value arguments and bindings. For an owning `T`, `if x=opt` takes the owner. Borrow the payload read-only with `if x=*p` for `p const *?T`, or `if x=r.item` for `r const *Row` with `item ?T`. Skip redundant `.close()` and `use`. Infallible `T.close()` returning `void` overrides recursive cleanup of fields, active payloads, arrays and `Vec` elements. Pending owners in `send(mk(),read()?)` unwind. Discarded `mk()` and receivers in `mk().count()` drop after use.
- `x.buf=next()?` closes the old buffer only on success. `with &x` permits the same field write. To reset a direct pointer parameter, compute `v` first, then `drop_val(p); *p=v`. Bind `x=mk()` before borrowing from it.
- `--release` strips `req`/`ens`/`inv` but retains bounds checks (trap 0x05) for slices, arrays, `Vec[i]` and `Buf[i]`. `--unchecked` opts out.
- Public functions and `iface` methods declare `uses mem alloc io net mmio panic sync` as needed. `_name` infers effects inherited by callers. `div` is informational. `trust` masks only `mem`. `trust arena` tracks views (`alloc`). Raw pointer ops, integer-to-pointer or enum casts, `str` to `bytes` and protected foreign field writes need `mem` or `trust`. For `x uint`, `b byte=x&255`, `x>>56` or `x%256` fit. Float to bool tests nonzero including NaN.
- `qq explain` or `SPEC.md` covers E020 nesting/mono cap, E114 const, E116 type/narrow, E117 >1GiB, E122 escape, E123 move/close, E130 borrow (`mutation:{file,line,col}`), E131 leak hint, E132 alias, E133 non-null, E134 Send, E135 freestanding, E136 stack limit.

## Builtins and standard library
- Pure builtins include `crc32_u8/u32/u64`, `popcnt`, `clz`, `ctz`, `bswap32/64` and `umulh`. Check effects before using `sys_random` (`io mem`, unavailable on `x86_64-raw`), `sha256_block` (`mem`) or `asm_u32` (`mmio`, constant word).
- `qq std bytes` lists public signatures. `qq find "parse decimal without allocation" --json` matches up to five public declarations by word prefix. Check inferred effects with `qq cost --json std/str`.
- For a typed worker, use `f=par.go(worker,job)?` then `result=f.join()`. Use `par.go_void` for no result or `s=par.scope()` and `s.go(worker,job)?` to join a group on scope exit. Move owned data such as `Buf` into the worker. Borrowed `str` fails E134.
- For binary input, `r=bytes.reader(input)`, `tag=r.take(2)?`, `n=r.u16_be()?` and `body=r.take(n)?` keep both views live. Try `qq ownership Reader.take --json std/bytes` or see `examples/frames.qq` in the source checkout. For decimal output, `str.fmt_u64(v,out)` needs `str.digits10(v)` bytes.
