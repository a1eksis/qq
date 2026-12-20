---
name: qq
description: Write, inspect, verify, package, format, compile, and diff-test qq v0.7 code.
---
# qq v0.7
Use bin/qq. Stage 0 qqc owns check/sigs/test, C11/native and interp. Presets and serve use bin/qq.

## CLI
- `qq help CMD` lists flags. Presets accept the same flags and files as their expansions, including --json.
- `qq serve [files...]` reuses checked code until edits. One query and one JSON reply per line. Send `c`, `safety` or `cost` for reports. Read `out` for `s` or `x NAME [-b N]` (text). For rows or counts use `refs NAME [--count]` (direct uses, parse only) or `impact NAME [--tests] [--count]` (transitive callers). On failure read `errors` or `err`. EOF exits.
- `qq cost --json FILE` gives effects, estimated frame and stack bytes (null stack for recursion or indirect calls), and direct alloc/realloc sites per function. Callees and loops affect actual allocations.
- `qq safety [--json] [files...]` aggregates `trust` + `trust arena`, typed `mem` ops (incl. instantiated generics), `E131` leak hints, ownership errors, and `proved`/`disproved`/`unknown`/`assumed` counts (`ok` may include `unknown`/`assumed`; check errors emit `null` verify counts).
- `qq m` = map --summary, `qq s` = sigs --no-deps --lines (parse only unless --layout), `qq x Name` = context --dense Name (definition, callees, refs). Add -b N to cap text at N UTF-8 bytes (min 4, ... marks omissions).
- `qq impact Vec.reserve --tests --json std/vec` lists dependent tests by shortest static path, including imports. Pass their `file` paths to `qq d`. Dynamic calls can be missed. Omit `--tests` to include functions, add `--count` for just the total.
- `qq s --json` includes generic declarations, `type_params`, and optional enum variant payload metadata (while keeping `variants` names stable). Methods list receiver parameters first.
- `qq c` = check --compact. Add --warn-leaks, --freestanding or --stack-limit N. --fix handles E104/E105 and E112 calls. Review JSON errors[].suggest ({p,s} byte replacement) for unique name corrections. --fix never applies suggestions.
- `qq c --fix --dry-run --json` previews one pass. Apply `edits` in order, replacing UTF-8 bytes [p[0],p[1]) in file with s. `qq c --fix --atomic` rechecks in memory before replacing each file, with best-effort rollback on write failure.
- `qq v` = verify --brief, `qq t` = test --fail-only, `qq d` = test --diff --fail-only. Only the requested files run tests. Include dependencies explicitly to run their tests. Filter with -k S. Example `qq d std/str.qq`. With --json, child logs go to stderr and unsupported interpreter tests count as skipped.
- `qq map -m M --lines` | sym Name|T.m [--dense] | std [mod] | fmt -w|--pretty|--dense|--check
- `qq get pkg[@v]|path:..|git:u#rev` | sync | list | pkg-verify. SHA-256 locks, $QQ_CACHE or ~/.qq/pkg.
- `qq build -t aarch64|aarch64-linux|x86_64-linux|x86_64-windows|wasm32|aarch64-raw|x86_64-raw|c11|native` [-O0..-O3] [--release] [--unchecked] [--freestanding] [--stack-limit N]. aarch64 emits signed Mach-O directly, native uses clang.

## Syntax & Types
- Peer and std auto-resolve mod.sym; optional import p [as a], import m.*, import m: A, B. Lazy prelude: Vec, Buf. _name is private.
- x=e binds mutable local; mut g=0 global; const K T[N]=[...] or T[_] immutable rodata. Flat methods: T.m(x): at col 0 (fields bare). a, b *T types BOTH as *T. Unbraced `: a; b` outside braces is rejected (E017).
- E114 covers rebinding `self` or a `for` variable, even in a closure. Update a mutable field with `self.n++`. `defer` sees later assignments to its original binding. `x T=e` starts a fresh binding.
- Unwrap `?T` once with `x=opt else tag`, `x=opt else return v`, `else break`, `else continue`, `else trap()`, `else { ... }` (terminating or fallback value; `assert(false)` diverges), `return opt else ...`, tail expression-body `opt else ...`, or `(opt else ...)`. Terminating block guards `cond else { ...; return }` and unparenthesized `trust { cond } else ...` also work (empty/non-terminating guard raises `E018`). Use `opt ?? v` for a fallback. `opt==none` and `opt!=none` check the outer tag without consuming a named value.
- Compact edits: a=b, omit space after comma, T{}, for _..n:, s[a..], x in A,B, omit trailing uint params, `match b: true: ...; false: ...` (exhaustive bool literals), `_: {}` empty match arms, nested `Foo<Bar<A, B>>()` / `x Box<Pair<uint, int>>=v` without spaces. Unannotated integer `const` (`MAX=255`, `NEG=-1`) narrows contextually when mathematically in range (out-of-range raises `E116`; typed `const K uint=1` stays strict). OR-patterns `a|b` may bind whenever every branch binds the same name/type set (any order, no duplicates; wildcards may differ).
- With `x uint`, write `b byte=x&255`, `b=x>>56` or `b=x%256` (`uses div`). Only the final operator proves the bound. `b=(x&255)+1` still raises E116.
- `Pt{=y x}` expands to `Pt{y=y x=x}`, `Pt{=y x=e}` and mid-literal `Resp{status=s =raw}` mix explicit and shorthand fields (shorthand stays active after `=field`), `Pt{y x}` stays positional. Each field once (E108).
- `f(b=g() a=h())` runs g then h. Positional args keep their index. Unknown or duplicate named args fail E121.
- Trailing defaults must be constant. `scale(x,k=3) uint: x*k` accepts scale(2) or scale(2,4). Function pointers require all arguments.
- `Box.Data(x)` infers `Box<T>` from a typed payload or expected result. Use `b Box<byte> = Box.Empty()` for a payload-free variant.
- Types: byte(u8) half(u16) word(u32) uint(u64,default) i8 i16 i32 int(i64) f32 f64 bool void str bytes []T T[N] ?T *T (const *T) fn(A)R. Generics, tagged enums, structural iface (16B {data,vtbl}, &x coerces, no impl).

## Safety, Errors, Effects (no GC, no lifetimes)
- **Automatic deterministic destruction (M3a + M3b):** Owning named locals, by-value params, `if`/`elif`/`while` optional binds, and by-value `match` payload binds automatically close on every exit path (normal return, `?`, `break`, `continue`, replacement `b = rhs`, unpack `_`) with zero-cost `DROP_STATIC` (incl. direct-return `skip_lid`) or compact drop flags (`DROP_FLAG`) across conditional moves, explicit `.close()`/`drop_val(&x)`, short-circuit ops, and `match` arms. Pending owning rvalue temporaries (`send(make_buffer(), read_header()?)`, structs, arrays, enum constructors) unwind LIFO on later operand early exits with zero cost when no later operand exits and transfer cleanly before callee errors. Structural cleanup drops inline owning struct/tuple fields (reverse), active enum payloads, present `?T`, and `T[N]` (`N>0`, `T[0]` no-op) across automatic drops, `use`, `T.has_close`, `drop_val(&x)` (evaluates operand once), and `Vec<Owning>`. Ambiguous multi-owner closes and partial-field closes of structural owners fail `E123`; `E130` JSON includes optional `mutation: {file,line,col}`. Discarded fresh owners and fresh scalar reads (`mk().n`, `mk_vec()[i]`, `mk_buf().len`) clean up immediately. For borrowed, owning or unproven projections (`E131`), bind the owner first. `b.push(f"{name}={v}")` appends directly when safe. `str.fmt_u64(v,out)` borrows the tail of out (at least str.digits10(v) bytes).
- Bounds checks (trap 0x05) on slices/arrays/Vec[i]/Buf[i] stay ON in --release (--unchecked opts out); req/ens/inv strip in --release.
- trust { ... } masks mem only; trust arena { ... } marks bump-arena returns (invalidated on reset/close).
- Strict cast whitelist: int->*T, int->enum, str->bytes require mem; str literals do not coerce to bytes without mem/trust. Foreign std ptr-owning and opaque structs block field writes and non-empty literals without mem; sync.{Mutex,Cond,Thread,Pool} and net.* also block empty {}/uninit.
- Float to bool is nonzero (±0 false, NaN true). Bool and fieldless enum to float use numeric values.
- Safety and limit codes (see SPEC.md for details): E020 nest/mono cap, E114 const, E117 >1GiB, E122 escape, E123 UAF/move, E130 borrow, E131 leak warn, E132 alias, E133 non-null, E134 Send, E135 freestanding, E136 stack-limit.
- Errors: type E=a|b, E-b, !fn() or !a|b; handle with ?, catch, !tag:, or _ = ...; guard a bool with `cond else tag`.
- Effects (uses): public fns pure by default (mem alloc io net mmio panic sync; _ infers; div informative). fn ptrs charge effects at capture. Notable: cpu_count(io), sync.spawn(mem sync), sync.pool_new(alloc io sync panic); alloc/realloc/free/read_fd/write_fd/run_proc include mem.

## Builtins & Stdlib
- `p=sync.pool_new(n)?` owns a movable pool. Call `p.wait()` to finish outstanding jobs or pass `&p` to `par.pool_submit`, `par.map`, `par.join` and `sync.par_for`. Scope exit drains jobs and joins workers.
- `json.push_f64(&buf,n)` writes a round-tripping decimal. NaN and infinities return false and leave buf unchanged.
- Pure: crc32_u8/u32/u64 popcnt clz ctz bswap32/64 umulh. Effectful: sys_random(io mem), sha256_block(mem), asm_u32(mmio, const word). x86_64-raw excludes sys_random.
- std: async bytes cli crypto fs gzip gzip_enc h2 hpack http io json json_ext log map(fixed default, opt-in keyed or random) math mem(Arena.dup trust arena, uses alloc) net(read_into) os par path pq(FIPS 203 ML-KEM-768, 0 trust) rand regex regex_ext sha3(FIPS 202 SHA3/SHAKE/Keccak-256, 0 trust) sort str(Buf.truncate) sync tar testing time tls toml url vec(Vec.at ?const *T, inferred Vec.retain, Vec.truncate).
