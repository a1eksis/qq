"""Adversarial memory-safety & expressiveness audit probes comparing qq v0.7.6 vs Rust.

Each probe is a minimal, standalone `.qq` program with ZERO `trust` and ZERO
`uses mem` in caller code (except `a2_arena_deref_store_uaf`, which specifically
probes `trust arena` provenance). Probes are organized into four axes:

- ``A_SOUNDNESS`` (``P0_SOUNDNESS``): Safe code accepted today that permits data
  races, heap/stack UAF, mutable aliasing, const mutation, double-close, or
  silent destructor leaks.
- ``A_PARITY`` (``P1_PARITY``): Disagreements between Stage 0
  (``target/release/qq``) and Selfhost (``bin/qq``) safety checkers.
- ``B_EXPRESSIVENESS`` (``P1_EXPRESSIVENESS``): Safe patterns accepted by Rust
  that ``qq v0.7.6`` rejects with false-positive borrow/mutability errors.
- ``C_BEYOND_RUST`` (``C_ADVANTAGE``): Safety guarantees ``qq v0.7.6`` already
  provides natively beyond Rust (0 ``'a`` lifetime ceremony, SMT ``verify``,
  static ``--stack-limit``, effect-gated ``--freestanding``).
- ``P2_REGRESSION``: Runtime-checked owner-replacement cases retained to catch
  regressions in close behavior.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class SafetyProbe:
    name: str
    axis: str             # "A_SOUNDNESS" | "A_PARITY" | "B_EXPRESSIVENESS" | "C_BEYOND_RUST"
    cluster: str          # Grouping label for scorecard & roadmap
    severity: str         # "P0_SOUNDNESS" | "P1_PARITY" | "P1_EXPRESSIVENESS" | "P2_REGRESSION" | "C_ADVANTAGE"
    rust_behavior: str    # Expected Rust compiler behavior
    qq_expected_now: str  # Observed qq v0.7.6 baseline ("PASS" | "ERR(E...)" | "DIFF(S0=...,SH=...)")
    qq_target_v08: str    # Target Wave 8H / v0.8 behavior
    summary: str          # Crisp 1-line diagnosis
    root_cause: str       # Exact file:line pointer in src/check/ & selfhost/src/
    code: str             # Minimal .qq repro
    cmd: tuple[str, ...] = ("check",)


@dataclass(frozen=True)
class RuntimeProof:
    name: str
    probe_name: str
    kind: str             # "DATA_RACE" | "STACK_UAF" | "HEAP_UAF" | "DOUBLE_CLOSE" | "CONST_MUT" | "OWNER_LEAK"
    safe_expectation: str
    bug_predicate: str    # Description of the UB/violation condition checked by harness
    code: str
    expected_safe_int: Optional[int] = None  # If set, bug confirmed when parsed int != expected_safe_int
    expected_bug_int: Optional[int] = None   # If set, bug confirmed when parsed int == expected_bug_int
    expected_bug_out: Optional[str] = None   # If set, bug confirmed when stdout.strip() == expected_bug_out


PROBES: list[SafetyProbe] = [
    # =========================================================================
    # CLUSTER A1: Concurrency / Send / Sync Data Races & Unsafe Pool Lifetime
    # =========================================================================
    SafetyProbe(
        name="a1_closure_self_shared_race",
        axis="A_SOUNDNESS",
        cluster="A1_CONCURRENCY",
        severity="P0_SOUNDNESS",
        rust_behavior="REJECT(E0277/E0596: !Sync & immutable Arc deref)",
        qq_expected_now="PASS",
        qq_target_v08="ERR(E114)",
        summary="Closure capturing `self` hides mutation from summary, letting `par.Shared<Box>.as_ref()` race across threads",
        root_cause="src/check/safety_sum.rs:309 (no Expr::Lambda arm in expr_flow); selfhost/src/safety_sum.qq:310",
        code="""import std/par
import std/sync
struct Box: n uint
Box.sneaky_inc():
 c Fn() void = || { self.n += 1 }
 c()
worker(sh par.Shared<Box>) uint uses alloc sync panic:
 for _..1000: sh.as_ref().sneaky_inc()
 0
f()!thread uses alloc sync panic:
 sh = par.shared(Box{n=0})
 f1 = par.go(worker, sh.clone())?
 f2 = par.go(worker, sh.clone())?
 _ = f1.join()
 _ = f2.join()
""",
    ),
    SafetyProbe(
        name="a1_par_pool_submit_fnptr_race",
        axis="A_SOUNDNESS",
        cluster="A1_CONCURRENCY",
        severity="P0_SOUNDNESS",
        rust_behavior="REJECT(E0277: `*mut u64` is !Send)",
        qq_expected_now="PASS",
        qq_target_v08="ERR(E134)",
        summary="Generic fn-value `par.pool_submit<*uint>` bypasses `check_par_call_send`, allowing concurrent writes to `*x`",
        root_cause="src/check/safety_expr.rs:198 & lambda.rs:186 (checks only direct ExprRes::Fn calls, not FnVal); selfhost/src/safety_expr.qq:270",
        code="""import std/par
import std/sync
bump(p *uint): *p += 1
f(x *uint)!thread uses alloc io sync panic:
 p = sync.pool_new(2)?
 sub = par.pool_submit<*uint>
 _ = sub(&p, bump, x)
 *x = 2
 p.wait()
 p.close()
""",
    ),
    SafetyProbe(
        name="a1_par_join2_fnptr_race",
        axis="A_SOUNDNESS",
        cluster="A1_CONCURRENCY",
        severity="P0_SOUNDNESS",
        rust_behavior="REJECT(E0277/E0499: !Send & aliased `&mut`)",
        qq_expected_now="PASS",
        qq_target_v08="ERR(E134)",
        summary="Generic fn-value `par.join2<W,W,...>` bypasses Send & aliasing checks -> live two-thread data race on `*x`",
        root_cause="src/check/safety_expr.rs:198 (FnVal skips check_par_call_send) + safety_borrow.rs:398 (Struct alias)",
        code="""import std/par
import std/sync
struct W: p *uint
w1(w W) uint { *(w.p) += 1; *(w.p) }
w2(w W) uint { *(w.p) += 2; *(w.p) }
f(x *uint)!thread uses alloc io sync panic:
 p = sync.pool_new(2)?
 r1 = 0; r2 = 0
 w = W{p=x}
 j2 = par.join2<W, W, uint, uint>
 j2(&p, w1, w, w2, w, &r1, &r2)
 p.close()
""",
    ),
    SafetyProbe(
        name="a1_sync_pool_double_close_uaf",
        axis="A_SOUNDNESS",
        cluster="A1_CONCURRENCY",
        severity="P0_SOUNDNESS",
        rust_behavior="REJECT(E0382: use of moved value)",
        qq_expected_now="PASS",
        qq_target_v08="ERR(E123)",
        summary="`sync.pool_new()` returns copyable raw `*Pool`; aliasing `q = p; p.close(); q.close()` double-frees OS pool",
        root_cause="std/sync.qq:260 (returns raw `*Pool` instead of owning handle) + safety_borrow.rs:103 (0-borrow ptr alias)",
        code="""import std/sync
f()!thread uses alloc io sync panic:
 p = sync.pool_new(1)?
 q = p
 p.close()
 q.close()
""",
    ),
    SafetyProbe(
        name="a1_sync_pool_uaf_via_box",
        axis="A_SOUNDNESS",
        cluster="A1_CONCURRENCY",
        severity="P0_SOUNDNESS",
        rust_behavior="REJECT(E0505: cannot move/drop while borrowed)",
        qq_expected_now="PASS",
        qq_target_v08="ERR(E130)",
        summary="Stashing `*sync.Pool` in a struct then calling `p.close(); b.p.wait()` uses freed `Pool` mutex/condvar",
        root_cause="std/sync.qq:260 (raw `*Pool`) + src/check/safety_pointer.rs:229 (no borrow edge seeded for fresh ptr return)",
        code="""import std/sync
struct Box: p *sync.Pool
f()!thread uses alloc io sync panic:
 p = sync.pool_new(1)?
 b = Box{p=&p}
 p.close()
 b.p.wait()
""",
    ),

    # =========================================================================
    # CLUSTER A2: Indirect Store & Summary Laundering (Heap/Stack UAF & Escape)
    # =========================================================================
    SafetyProbe(
        name="a2_deref_store_view_uaf",
        axis="A_SOUNDNESS",
        cluster="A2_INDIRECT_STORE",
        severity="P0_SOUNDNESS",
        rust_behavior="REJECT(E0502: mutable borrow while `s` borrows `b`)",
        qq_expected_now="PASS",
        qq_target_v08="ERR(E130)",
        summary="Storing `b.as_str()` through `*p = b.as_str()` drops borrow edge on `s` -> live heap UAF after `b.reserve`",
        root_cause="src/check/safety_alias.rs:71-86 (store_owners uses local_root_vid, returns None on Expr::Deref); selfhost/src/safety.qq",
        code="""import std/str
f() byte uses alloc:
 use b = str.repeat("hello", 10)
 s = ""
 p = &s
 *p = b.as_str()
 b.reserve(4096)
 s[0]
""",
    ),
    SafetyProbe(
        name="a2_ptr_field_store_view_uaf",
        axis="A_SOUNDNESS",
        cluster="A2_INDIRECT_STORE",
        severity="P0_SOUNDNESS",
        rust_behavior="REJECT(E0502: mutable borrow while `h.s` borrows `b`)",
        qq_expected_now="PASS",
        qq_target_v08="ERR(E130)",
        summary="Storing `b.as_str()` through pointer field `p.s = b.as_str()` drops borrow edge on `h` -> heap UAF",
        root_cause="src/check/safety_alias.rs:76 (store_owners only peels Ty::Struct, not Ty::Ptr); selfhost/src/safety.qq",
        code="""import std/str
struct H: s str
f() byte uses alloc:
 use b = str.repeat("hello", 10)
 h = H{s=""}
 p = &h
 p.s = b.as_str()
 b.reserve(4096)
 h.s[0]
""",
    ),
    SafetyProbe(
        name="a2_slice_store_view_into_arr_uaf",
        axis="A_SOUNDNESS",
        cluster="A2_INDIRECT_STORE",
        severity="P0_SOUNDNESS",
        rust_behavior="REJECT(E0502: mutable borrow while `arr[0]` borrows `b`)",
        qq_expected_now="PASS",
        qq_target_v08="ERR(E130)",
        summary="Storing `b.as_str()` into slice `sl = arr[..]; sl[0] = b.as_str()` fails to attach borrow to `arr` -> heap UAF",
        root_cause="src/check/safety_alias.rs:89-102 (share_store only propagates to SLICE_PARAM, not local array owner `arr`)",
        code="""import std/str
f() byte uses alloc:
 use b = str.repeat("hello", 10)
 arr str[1] = [""]
 sl = arr[..]
 sl[0] = b.as_str()
 b.reserve(4096)
 arr[0][0]
""",
    ),
    SafetyProbe(
        name="a2_vec_as_slice_store_view_uaf",
        axis="A_SOUNDNESS",
        cluster="A2_INDIRECT_STORE",
        severity="P0_SOUNDNESS",
        rust_behavior="REJECT(E0502: mutable borrow while `v[0]` borrows `b`)",
        qq_expected_now="PASS",
        qq_target_v08="ERR(E130)",
        summary="Storing `b.as_str()` via `v.as_slice()[0] = b.as_str()` drops borrow edge on `v` -> heap UAF",
        root_cause="src/check/safety_alias.rs:78-84 (local_root_vid returns None for call expr `v.as_slice()`)",
        code="""import std/str
import std/vec
f() byte uses alloc:
 use b = str.repeat("hello", 10)
 use v = vec.new<str>()
 v.push("")
 v.as_slice()[0] = b.as_str()
 b.reserve(4096)
 v[0][0]
""",
    ),
    SafetyProbe(
        name="a2_arena_deref_store_uaf",
        axis="A_SOUNDNESS",
        cluster="A2_INDIRECT_STORE",
        severity="P0_SOUNDNESS",
        rust_behavior="REJECT(E0502: arena reset invalidates borrowed slice)",
        qq_expected_now="PASS",
        qq_target_v08="ERR(E130)",
        summary="Storing `trust arena` view via `*q = a.take(4)` drops `arena_borrows` edge on `s` -> UAF after `a.reset()`",
        root_cause="src/check/safety_alias.rs:71-86 (store_owners drops own.1 arena owners on Expr::Deref)",
        code="""struct Pool: buf *byte, used uint
pnew() Pool uses alloc: trust { Pool{buf=alloc(128) used=0} }
Pool.take(n uint) str uses alloc:
 trust arena:
  out = buf[used..used + n]
  used += n
  out as str
Pool.reset(): used = 0
Pool.close() uses alloc: trust { if (buf as uint)!=0 { free(buf); buf = 0 as *byte } }
f() byte uses alloc:
 use a = pnew()
 s = ""
 q = &s
 *q = a.take(4)
 a.reset()
 s[0]
""",
    ),
    SafetyProbe(
        name="a2_deref_escape_stack_ptr",
        axis="A_SOUNDNESS",
        cluster="A2_INDIRECT_STORE",
        severity="P0_SOUNDNESS",
        rust_behavior="REJECT(E0597: `x` does not live long enough)",
        qq_expected_now="PASS",
        qq_target_v08="ERR(E122)",
        summary="Writing `&x` via pointer-to-local `*pp = &x` skips `st.alias` on `p` -> returns dangling stack pointer",
        root_cause="src/check/safety.rs:411-415 (escape_store_target & local_root_vid both None for `*pp`); selfhost/src/safety.qq",
        code="""f(d *uint) *uint:
 p = d
 pp = &p
 x = 42
 *pp = &x
 p
""",
    ),
    SafetyProbe(
        name="a2_closure_cap_vec_alias_escape",
        axis="A_SOUNDNESS",
        cluster="A2_INDIRECT_STORE",
        severity="P0_SOUNDNESS",
        rust_behavior="REJECT(E0597: borrowed `x` does not live long enough)",
        qq_expected_now="PASS",
        qq_target_v08="ERR(E122)",
        summary="Taking local alias `q = &v` to captured `Vec<*uint>` inside closure defeats `is_global_place` -> stack UAF",
        root_cause="src/check/safety_arena.rs:51-60 (is_global_place ignores local aliases to Capture/Global); selfhost/src/safety_arena.qq",
        code="""import std/vec
apply(cb Fn(*uint) void uses alloc) uses alloc:
 x = 42
 cb(&x)
f() uint uses alloc panic:
 use v = vec.new<*uint>()
 apply(|p *uint| { q = &v; q.push(p) })
 *(v[0])
""",
    ),
    SafetyProbe(
        name="a2_launder_helper_ptr_escape",
        axis="A_SOUNDNESS",
        cluster="A2_INDIRECT_STORE",
        severity="P0_SOUNDNESS",
        rust_behavior="REJECT(E0597: `x` does not live long enough)",
        qq_expected_now="PASS",
        qq_target_v08="ERR(E122)",
        summary="4-line helper `q = &b; q.p = a; b.p` forges `fn_ret_borrows == 0`, allowing arbitrary stack-pointer escape",
        root_cause="src/check/safety_sum.rs:236-241 (stmts_flow only updates fl.env for direct Struct/Array targets, not `*q`/`q.p`)",
        code="""struct Box: p ?*uint
launder(a *uint) ?*uint:
 b = Box{p=none}
 q = &b
 q.p = a
 b.p
dangling() ?*uint:
 x = 42
 launder(&x)
""",
    ),
    SafetyProbe(
        name="a2_launder_helper_str_uaf",
        axis="A_SOUNDNESS",
        cluster="A2_INDIRECT_STORE",
        severity="P0_SOUNDNESS",
        rust_behavior="REJECT(E0502: mutable borrow while `s` borrows `b`)",
        qq_expected_now="PASS",
        qq_target_v08="ERR(E130)",
        summary="4-line helper `s = \"\"; q = &s; *q = b.as_str(); s` forges `fn_ret_borrows == 0` -> arbitrary heap UAF",
        root_cause="src/check/safety_sum.rs:236-241 (deref write to local does not taint fl.env[target])",
        code="""import std/str
launder(b *str.Buf) str:
 s = ""
 q = &s
 *q = b.as_str()
 s
f() byte uses alloc:
 use b = str.repeat("hello", 10)
 s = launder(&b)
 b.reserve(4096)
 s[0]
""",
    ),

    # =========================================================================
    # CLUSTER A3: contains_mut_ptr([]T) Bug & Aggregate Mutable Aliasing Collapse
    # =========================================================================
    SafetyProbe(
        name="a3_slice_uint_struct_alias",
        axis="A_SOUNDNESS",
        cluster="A3_ALIASING",
        severity="P0_SOUNDNESS",
        rust_behavior="REJECT(E0499: cannot borrow `a` as mutable more than once)",
        qq_expected_now="PASS",
        qq_target_v08="ERR(E132)",
        summary="`contains_mut_ptr([]uint)` returns `false`, permitting two aliased mutable `[]uint` slices in a struct/array/tuple",
        root_cause="src/check/safety_util.rs:184 (`Ty::Slice(i)` recurses on `i` instead of returning `true`); selfhost/src/safety_util.qq:224",
        code="""struct Pair: a []uint, b []uint
f():
 a = [1, 2, 3, 4]
 p = Pair{a=a[..], b=a[..]}
 p.a[0] = 9
 p.b[0] = 8
""",
    ),
    SafetyProbe(
        name="a3_slice_uint_call_no_inval",
        axis="A_SOUNDNESS",
        cluster="A3_ALIASING",
        severity="P0_SOUNDNESS",
        rust_behavior="REJECT(E0502: mutable borrow of `v` while `p` is live)",
        qq_expected_now="PASS",
        qq_target_v08="ERR(E130)",
        summary="`invalidate_mut_ptr_args` skips `[]uint` parameters because `contains_mut_ptr([]uint) == false` -> stale `*p`",
        root_cause="src/check/safety_expr.rs:348 & safety_util.rs:184; selfhost/src/safety_expr.qq & safety_util.qq:224",
        code="""import std/vec
smash(s []uint): s[0] = 99
f() uint uses alloc:
 use v = vec.new<uint>()
 v.push(1)
 p = &v[0]
 smash(v[..])
 *p
""",
    ),
    SafetyProbe(
        name="a3_slice_uint_iter_mut_call",
        axis="A_SOUNDNESS",
        cluster="A3_ALIASING",
        severity="P0_SOUNDNESS",
        rust_behavior="REJECT(E0502: cannot borrow `a` as mutable while iterating)",
        qq_expected_now="PASS",
        qq_target_v08="ERR(E130)",
        summary="Mutating an iterated array through a `[]uint` helper bypasses iterator invalidation (`contains_mut_ptr([]uint) == false`)",
        root_cause="src/check/safety_expr.rs:348 & safety_util.rs:184",
        code="""smash(s []uint): s[0] = 99
f():
 a = [1, 2, 3]
 for x in a:
  smash(a[..])
  _ = x
""",
    ),
    SafetyProbe(
        name="a3_slice_uint_fnptr_no_inval",
        axis="A_SOUNDNESS",
        cluster="A3_ALIASING",
        severity="P0_SOUNDNESS",
        rust_behavior="REJECT(E0502: mutable borrow while `p` is live)",
        qq_expected_now="PASS",
        qq_target_v08="ERR(E130)",
        summary="Calling `fp(v[..])` through a fn pointer skips invalidation because `contains_mut_ptr([]uint) == false`",
        root_cause="src/check/safety_arena.rs:403 & safety_util.rs:184; selfhost/src/safety_arena.qq",
        code="""import std/vec
smash(s []uint): s[0] = 99
f() uint uses alloc:
 use v = vec.new<uint>()
 v.push(1)
 p = &v[0]
 fp = smash
 fp(v[..])
 *p
""",
    ),
    SafetyProbe(
        name="a3_bytes_struct_wrap_alias",
        axis="A_SOUNDNESS",
        cluster="A3_ALIASING",
        severity="P0_SOUNDNESS",
        rust_behavior="REJECT(E0499: two `&mut [u8]` wrappers in one call)",
        qq_expected_now="PASS",
        qq_target_v08="ERR(E132)",
        summary="`push_elem` in `push_arg_borrows` omits `Slice`/`Bytes`, allowing `both(W{a[..]}, W{a[..]})` mutable aliasing",
        root_cause="src/check/safety_borrow.rs:379 (omits Ty::Slice | Ty::Bytes); selfhost/src/safety_alias.qq:155",
        code="""struct W: s bytes
both(a W, b W): a.s[0] = b.s[0] + 1
f():
 a byte[4] = [1, 2, 3, 4]
 both(W{a[..]}, W{a[..]})
""",
    ),
    SafetyProbe(
        name="a3_ptr_struct_local_alias",
        axis="A_SOUNDNESS",
        cluster="A3_ALIASING",
        severity="P0_SOUNDNESS",
        rust_behavior="REJECT(E0382: `&mut` wrapper is non-Copy)",
        qq_expected_now="PASS",
        qq_target_v08="ERR(E132)",
        summary="Local struct `w = W{p=&x}` passed twice as `both(w, w)` bypasses E132 because `call_arg_is_mut` ignores structs",
        root_cause="src/check/safety_borrow.rs:368 & 400 (mut_t ignores contains_mut_ptr); selfhost/src/safety_alias.qq:121 & 215",
        code="""struct W: p *uint
both(a W, b W): *a.p = *b.p + 1
f():
 x = 1
 w = W{p=&x}
 both(w, w)
""",
    ),
    SafetyProbe(
        name="a3_ptr_opt_local_alias",
        axis="A_SOUNDNESS",
        cluster="A3_ALIASING",
        severity="P0_SOUNDNESS",
        rust_behavior="REJECT(E0382: `Option<&mut u64>` is non-Copy)",
        qq_expected_now="PASS",
        qq_target_v08="ERR(E132)",
        summary="Local `?*uint` passed twice as `both(o, o)` bypasses E132 (two active mutable pointers to `x` in same call)",
        root_cause="src/check/safety_borrow.rs:368 & 400 (Ty::Opt not checked via contains_mut_ptr); selfhost/src/safety_alias.qq:121",
        code="""both(a ?*uint, b ?*uint):
 if p = a: *p += 1
 if q = b: *q += 1
f():
 x = 1
 o ?*uint = &x
 both(o, o)
""",
    ),
    SafetyProbe(
        name="a3_ptr_enum_local_alias",
        axis="A_SOUNDNESS",
        cluster="A3_ALIASING",
        severity="P0_SOUNDNESS",
        rust_behavior="REJECT(E0382: enum holding `&mut` is non-Copy)",
        qq_expected_now="PASS",
        qq_target_v08="ERR(E132)",
        summary="Local enum `e = E.P(&x)` passed twice as `both(e, e)` bypasses E132 mutable aliasing check",
        root_cause="src/check/safety_borrow.rs:368 & 400 (Ty::Enum not checked via contains_mut_ptr); selfhost/src/safety_alias.qq:121",
        code="""enum E: P(*uint), N
both(a E, b E):
 match a { P(p): *p += 1, N: {} }
 match b { P(q): *q += 1, N: {} }
f():
 x = 1
 e = E.P(&x)
 both(e, e)
""",
    ),
    SafetyProbe(
        name="a3_slice_param_str_mut",
        axis="A_SOUNDNESS",
        cluster="A3_ALIASING",
        severity="P0_SOUNDNESS",
        rust_behavior="REJECT(E0502: cannot mutate `a` while `&str` borrows it)",
        qq_expected_now="PASS",
        qq_target_v08="ERR(E130)",
        summary="Mutating a `bytes` param `a[0] = 90` fails to invalidate `s = a as str` -> mutates bytes behind immutable `str`",
        root_cause="src/check/safety_state.rs:270 (`if owner & SLICE_PARAM != 0 { return; }` skips borrow invalidation); selfhost/src/safety_state.qq:370",
        code="""f(a bytes) byte:
 s = a as str
 a[0] = 90
 s[0]
""",
    ),

    # =========================================================================
    # CLUSTER A4: Summary Blind Spots (Lambda, With-Close) & Shallow const *T
    # =========================================================================
    SafetyProbe(
        name="a4_closure_self_mut_e130",
        axis="A_SOUNDNESS",
        cluster="A4_SUMMARIES_CONST",
        severity="P0_SOUNDNESS",
        rust_behavior="REJECT(E0502: mutable borrow while `s` is live)",
        qq_expected_now="PASS",
        qq_target_v08="ERR(E130)",
        summary="Method mutating `self.v` inside a closure reports `fn_mutates_self == false` -> UAF on `s = b.v.as_slice()`",
        root_cause="src/check/safety_sum.rs:309 (expr_flow has no Expr::Lambda arm -> captures lost); selfhost/src/safety_sum.qq",
        code="""import std/vec
struct Box: v vec.Vec<uint>
Box.sneaky_push() uses alloc:
 c Fn() void uses alloc = || { self.v.push(99) }
 c()
f() uint uses alloc:
 use b = Box{v=vec.new<uint>()}
 b.v.push(1)
 s = b.v.as_slice()
 b.sneaky_push()
 s[0]
""",
    ),
    SafetyProbe(
        name="a4_closure_self_mut_const_e114",
        axis="A_SOUNDNESS",
        cluster="A4_SUMMARIES_CONST",
        severity="P0_SOUNDNESS",
        rust_behavior="REJECT(E0596: cannot borrow `*b` as mutable)",
        qq_expected_now="PASS",
        qq_target_v08="ERR(E114)",
        summary="Method mutating `self.n` via closure bypasses `check_const_method_call` -> mutates through `const *Box`",
        root_cause="src/check/safety_sum.rs:309 (Expr::Lambda missing -> mut_self=false) + safety_arena.rs:336",
        code="""struct Box: n uint
Box.sneaky_inc():
 c Fn() void = || { self.n += 1 }
 c()
f(b const *Box):
 b.sneaky_inc()
""",
    ),
    SafetyProbe(
        name="a4_closure_param_wrapper_e130",
        axis="A_SOUNDNESS",
        cluster="A4_SUMMARIES_CONST",
        severity="P0_SOUNDNESS",
        rust_behavior="REJECT(E0502: mutable borrow while `s` is live)",
        qq_expected_now="PASS",
        qq_target_v08="ERR(E130)",
        summary="Helper mutating `w.v` inside a closure reports `fn_mutates_param == 0` -> stale slice UAF",
        root_cause="src/check/safety_sum.rs:309 (Expr::Lambda missing in expr_flow)",
        code="""import std/vec
struct W: v *vec.Vec<uint>
sneaky_push(w W) uses alloc:
 c Fn() void uses alloc = || { w.v.push(99) }
 c()
f() uint uses alloc:
 use v = vec.new<uint>()
 v.push(1)
 s = v.as_slice()
 sneaky_push(W{v=&v})
 s[0]
""",
    ),
    SafetyProbe(
        name="a4_with_close_summary_bypass",
        axis="A_SOUNDNESS",
        cluster="A4_SUMMARIES_CONST",
        severity="P0_SOUNDNESS",
        rust_behavior="REJECT(E0382: use of moved/dropped field)",
        qq_expected_now="PASS",
        qq_target_v08="ERR(E123)",
        summary="Closing a field via `with w; b.close()` reports `fn_closes_arg == 0` -> live double-close & UAF in caller",
        root_cause="src/check/safety_arena.rs:170 (direct_mask_ext only matches ExprRes::Local, omits WithField); selfhost/src/safety_arena.qq",
        code="""import std/str
struct W: b str.Buf
sneaky_close(w *W) uses alloc:
 with w
 b.close()
f() uses alloc:
 w = W{b=str.repeat("hi", 4)}
 sneaky_close(&w)
 w.b.push("boom")
""",
    ),
    SafetyProbe(
        name="a4_const_ptr_shallow_mut_ptr_field",
        axis="A_SOUNDNESS",
        cluster="A4_SUMMARIES_CONST",
        severity="P0_SOUNDNESS",
        rust_behavior="REJECT(E0596: `&W` cannot mutate through `&mut` field)",
        qq_expected_now="PASS",
        qq_target_v08="ERR(E114)",
        summary="Shallow `const *W` permits writing `*(cw.p) = 99` through an inner mutable `*uint` field without `trust`",
        root_cause="src/check/fx.rs:340-345 (is_const_lvalue stops at inner Ty::Ptr); selfhost/src/consts.qq:471-480",
        code="""struct W: p *uint
f(cw const *W):
 *(cw.p) = 99
""",
    ),

    # =========================================================================
    # CLUSTER A5: Destructor Leaks & `defer` Pointer Rebinding
    # =========================================================================
    SafetyProbe(
        name="a5_defer_ptr_rebind_leak",
        axis="A_SOUNDNESS",
        cluster="A5_DROPS_DEFER",
        severity="P0_SOUNDNESS",
        rust_behavior="REJECT(E0506: cannot reassign `p` while borrowed by defer/guard)",
        qq_expected_now="PASS",
        qq_target_v08="ERR(E123)",
        summary="Rebinding `p = &b` after `defer p.close()` silently skips closing `a` at scope exit (resource/lock leak)",
        root_cause="src/check/safety_defer.rs:115 (marks pointee `a` deferred, not pointer `p` itself); selfhost/src/safety_defer.qq",
        code="""import std/str
f() uses alloc:
 a = str.repeat("a", 4)
 b = str.repeat("b", 4)
 p = &a
 defer p.close()
 p = &b
""",
    ),
    SafetyProbe(
        name="a5_nested_owner_field_replace_leak",
        axis="A_SOUNDNESS",
        cluster="A5_DROPS_DEFER",
        severity="P2_REGRESSION",
        rust_behavior="ACCEPT (drops both overwritten and final owning values)",
        qq_expected_now="PASS",
        qq_target_v08="PASS",
        summary="Nested owning-field replacement must close the overwritten value before the final value leaves scope",
        root_cause="bench/audit_safety_gaps.py::_run_runtime_proof",
        code="""import std/str
struct Inner: b str.Buf
struct Outer: inn Inner
f() uses alloc:
 o = Outer{inn=Inner{b=str.repeat("old", 4)}}
 o.inn.b = str.repeat("new", 4)
""",
    ),
    SafetyProbe(
        name="a5_deref_overwrite_owner_leak",
        axis="A_SOUNDNESS",
        cluster="A5_DROPS_DEFER",
        severity="P2_REGRESSION",
        rust_behavior="ACCEPT (drops both overwritten and final owning values)",
        qq_expected_now="PASS",
        qq_target_v08="PASS",
        summary="Pointer-target replacement must close the overwritten value before the final value leaves scope",
        root_cause="bench/audit_safety_gaps.py::_run_runtime_proof",
        code="""import std/str
f() uses alloc:
 b = str.repeat("old", 4)
 p = &b
 *p = str.repeat("new", 4)
""",
    ),
    SafetyProbe(
        name="a5_array_elem_overwrite_owner_leak",
        axis="A_SOUNDNESS",
        cluster="A5_DROPS_DEFER",
        severity="P2_REGRESSION",
        rust_behavior="ACCEPT (drops both overwritten and final owning values)",
        qq_expected_now="PASS",
        qq_target_v08="PASS",
        summary="Array-element replacement must close the overwritten value before the array leaves scope",
        root_cause="bench/audit_safety_gaps.py::_run_runtime_proof",
        code="""import std/str
f() uses alloc:
 a str.Buf[2] = [str.repeat("a", 4), str.repeat("b", 4)]
 a[0] = str.repeat("c", 4)
""",
    ),

    # =========================================================================
    # AXIS A PARITY: Stage 0 vs Selfhost Safety Checker Disagreements
    # =========================================================================
    SafetyProbe(
        name="p1_closure_alias_direct_diff",
        axis="A_PARITY",
        cluster="P1_PARITY",
        severity="P1_PARITY",
        rust_behavior="REJECT(E0499: two `FnMut` closures capturing `&mut x`)",
        qq_expected_now="DIFF(S0=ERR(E132),SH=PASS)",
        qq_target_v08="ERR(E132)",
        summary="Selfhost misses E132 on aliased closures `both(c1, c2)` because `sm.is_iface` omits `K_CLOSURE`",
        root_cause="selfhost/src/safety_alias.qq:155,186,215,293 vs src/check/safety_borrow.rs:376,379,400",
        code="""both(a Fn() void, b Fn() void) { a(); b() }
f():
 x = 1
 c1 Fn() void = || { x += 1 }
 c2 Fn() void = || { x += 1 }
 both(c1, c2)
""",
    ),
    SafetyProbe(
        name="p1_closure_alias_struct_diff",
        axis="A_PARITY",
        cluster="P1_PARITY",
        severity="P1_PARITY",
        rust_behavior="REJECT(E0499: two structs wrapping `FnMut` capturing `&mut x`)",
        qq_expected_now="DIFF(S0=ERR(E132),SH=PASS)",
        qq_target_v08="ERR(E132)",
        summary="Selfhost misses E132 on `both(W{c1}, W{c2})` while Stage 0 rejects it (`_push_agg_elem` omits `K_CLOSURE`)",
        root_cause="selfhost/src/safety_alias.qq:155 vs src/check/safety_borrow.rs:379",
        code="""struct W: f Fn() void
both(a W, b W) { a.f(); b.f() }
f():
 x = 1
 c1 Fn() void = || { x += 1 }
 c2 Fn() void = || { x += 1 }
 both(W{c1}, W{c2})
""",
    ),
    SafetyProbe(
        name="p1_const_struct_slice_diff",
        axis="A_PARITY",
        cluster="P1_PARITY",
        severity="P1_PARITY",
        rust_behavior="REJECT(E0596: `&W` cannot mutate through `&mut [u64]` field)",
        qq_expected_now="DIFF(S0=PASS,SH=ERR(E114))",
        qq_target_v08="ERR(E114)",
        summary="Stage 0 allows `cw.s[0] = 99` on `const *W` (shallow), while Selfhost rejects it with E114 (deep const)",
        root_cause="src/check/fx.rs:346-351 (Index ignores Slice/Bytes) vs selfhost/src/consts.qq:472-476",
        code="""struct W: s []uint
f(cw const *W):
 cw.s[0] = 99
""",
    ),
    SafetyProbe(
        name="p1_defer_rebind_code_diff",
        axis="A_PARITY",
        cluster="P1_PARITY",
        severity="P1_PARITY",
        rust_behavior="REJECT(E0506/E0597: pointer rebound to shorter-lived `b`)",
        qq_expected_now="DIFF(S0=ERR(E123),SH=ERR(E130))",
        qq_target_v08="ERR(E123)",
        summary="Stage 0 reports E123 while Selfhost reports E130 when `defer p.close()` pointer is rebound to later-declared `b`",
        root_cause="src/check/safety_defer.rs:164 vs selfhost/src/safety_defer.qq:173 (cleanup closed-flag check order)",
        code="""import std/str
f() uses alloc:
 a = str.repeat("a", 4)
 p = &a
 defer p.close()
 b = str.repeat("b", 4)
 p = &b
""",
    ),

    # =========================================================================
    # AXIS B: High-Impact Expressiveness Gaps vs Rust (False Positives Today)
    # =========================================================================
    SafetyProbe(
        name="b1_const_slice_dot_uint",
        axis="B_EXPRESSIVENESS",
        cluster="B1_CONST_SLICE",
        severity="P1_EXPRESSIVENESS",
        rust_behavior="ACCEPT (`fn dot(a: &[u64], b: &[u64])`)",
        qq_expected_now="ERR(E132)",
        qq_target_v08="PASS",
        summary="No `const []T`: read-only `dot(v[..], v[..])` triggers false-positive mutable-alias E132",
        root_cause="src/check/safety_borrow.rs:369 (all Ty::Slice(_) treated as mutable); needs `const []T`",
        code="""dot(a []uint, b []uint) uint:
 s = 0
 for i..a.len: s += a[i] * b[i]
 s
f() uint:
 v = [1, 2, 3, 4]
 dot(v[..], v[..])
""",
    ),
    SafetyProbe(
        name="b1_const_slice_struct_overlap",
        axis="B_EXPRESSIVENESS",
        cluster="B1_CONST_SLICE",
        severity="P1_EXPRESSIVENESS",
        rust_behavior="ACCEPT (`fn overlap(a: &[Rect], b: &[Rect])`)",
        qq_expected_now="ERR(E132)",
        qq_target_v08="PASS",
        summary="No `const []T`: read-only struct slice helper `overlap(rs[..], rs[..])` fails with E132",
        root_cause="src/check/safety_borrow.rs:369 (all Ty::Slice(_) treated as mutable); needs `const []T`",
        code="""struct Rect: w, h f64
overlap(a []Rect, b []Rect) f64: a[0].w + b[0].h
f() f64:
 rs Rect[2] = [Rect{1.0, 2.0}, Rect{3.0, 4.0}]
 overlap(rs[..], rs[..])
""",
    ),
    SafetyProbe(
        name="b1_const_arr_readonly_slice",
        axis="B_EXPRESSIVENESS",
        cluster="B1_CONST_SLICE",
        severity="P1_EXPRESSIVENESS",
        rust_behavior="ACCEPT (`const K: [u64; 4]; sum(&K)`)",
        qq_expected_now="ERR(E114)",
        qq_target_v08="PASS",
        summary="No `const []T`: immutable `const` arrays cannot be passed to read-only slice helpers without copying",
        root_cause="src/check/safety_util.rs:453 (`const` array cannot coerce to mutable `[]uint`); needs `const []T`",
        code="""const K uint[4] = [1, 2, 3, 4]
sum(a []uint) uint:
 s = 0
 for x in a: s += x
 s
f() uint: sum(K[..])
""",
    ),
    SafetyProbe(
        name="b2_split_3way_dynamic",
        axis="B_EXPRESSIVENESS",
        cluster="B2_SPLIT_MUT",
        severity="P1_EXPRESSIVENESS",
        rust_behavior="ACCEPT (`split_at_mut` chained for 3 disjoint mutable slices)",
        qq_expected_now="ERR(E132)",
        qq_target_v08="PASS",
        summary="3-way dynamic split `touch3(a[..i], a[i..j], a[j..])` rejected because `slice_bounds` hardcodes `args.len() == 2`",
        root_cause="src/check/safety_alias.rs:196 (`args.len() == 2`); selfhost/src/safety_index.qq",
        code="""touch3(a, b, c []uint) { a[0] = 1; b[0] = 2; c[0] = 3 }
f(i, j uint):
 a = [0, 0, 0, 0, 0, 0]
 touch3(a[..i], a[i..j], a[j..])
""",
    ),
    SafetyProbe(
        name="b2_split_struct_slice",
        axis="B_EXPRESSIVENESS",
        cluster="B2_SPLIT_MUT",
        severity="P1_EXPRESSIVENESS",
        rust_behavior="ACCEPT (`let (l, r) = a.split_at_mut(m)` on `&mut [Pt]`)",
        qq_expected_now="ERR(E132)",
        qq_target_v08="PASS",
        summary="Dynamic disjoint split `swap_s(a[..m], a[m..])` rejected for POD struct slices (`[]Pt`)",
        root_cause="src/check/safety_alias.rs:174 (restricts slice_bounds elem to Int|Float|Bool)",
        code="""struct Pt: x, y uint
swap_s(a, b []Pt) { a[0].x = b[0].x }
f(m uint):
 a Pt[4]
 swap_s(a[..m], a[m..])
""",
    ),
    SafetyProbe(
        name="b2_split_bound_locals",
        axis="B_EXPRESSIVENESS",
        cluster="B2_SPLIT_MUT",
        severity="P1_EXPRESSIVENESS",
        rust_behavior="ACCEPT (`let (lo, hi) = a.split_at_mut(m); swap_s(lo, hi)`)",
        qq_expected_now="ERR(E132)",
        qq_target_v08="PASS",
        summary="Disjoint split slices bound to local vars (`lo = a[..m]; hi = a[m..]; swap_s(lo, hi)`) lose disjointness proof",
        root_cause="src/check/safety_alias.rs:164 (slice_bounds only inspects inline Expr::Slice call args)",
        code="""swap_s(a, b []uint) { t = a[0]; a[0] = b[0]; b[0] = t }
f(m uint):
 a = [1, 2, 3, 4]
 lo = a[..m]
 hi = a[m..]
 swap_s(lo, hi)
""",
    ),
    SafetyProbe(
        name="b3_parser_str_next_twice",
        axis="B_EXPRESSIVENESS",
        cluster="B3_STR_FIELD",
        severity="P1_EXPRESSIVENESS",
        rust_behavior="ACCEPT (`fn next(&mut self) -> &'a str` on `Parser<'a>`)",
        qq_expected_now="ERR(E130)",
        qq_target_v08="PASS",
        summary="Parser method returning slice of `self.src` while advancing `self.pos` invalidates prior tokens (`std/html` friction)",
        root_cause="src/check/safety_sum.rs & safety_field.rs:408 (ret_borrows collapses `src` field borrow onto whole `self`)",
        code="""struct Parser: src str, pos uint
Parser.next() str:
 s = src[pos..pos+1]
 pos += 1
 s
f(input str) uint:
 p = Parser{src=input, pos=0}
 a = p.next()
 b = p.next()
 a.len + b.len
""",
    ),
    SafetyProbe(
        name="b3_lexer_buf_as_str_pos_inc",
        axis="B_EXPRESSIVENESS",
        cluster="B3_STR_FIELD",
        severity="P1_EXPRESSIVENESS",
        rust_behavior="ACCEPT (split field borrow: `&lx.src` vs `&mut lx.pos`)",
        qq_expected_now="ERR(E130)",
        qq_target_v08="PASS",
        summary="Mutating scalar sibling `lx.pos += 1` on local struct invalidates `s = lx.src.as_str()`",
        root_cause="src/check/safety_field.rs:257 (`inline_field` on local Ty::Struct requires written field to be scalar_storage, not scalar!)",
        code="""import std/str
struct Lexer: src str.Buf, pos uint
f() uint uses alloc:
 use lx = Lexer{src=str.repeat("abc", 1), pos=0}
 s = lx.src.as_str()
 lx.pos += 1
 s.len
""",
    ),
    SafetyProbe(
        name="b4_two_phase_local_method",
        axis="B_EXPRESSIVENESS",
        cluster="B4_TWO_PHASE",
        severity="P1_EXPRESSIVENESS",
        rust_behavior="ACCEPT (two-phase borrow on `vm.items.push(vm.mk_ty())`)",
        qq_expected_now="ERR(E132)",
        qq_target_v08="PASS",
        summary="Two-phase borrow `vm.items.push(vm.mk_ty())` fails on local `vm` (only enabled for pointer parameters)",
        root_cause="src/check/reserve.rs:44 (`reservation_head` calls `parameter_root`, rejecting locals)",
        code="""import std/vec
struct Vm: items vec.Vec<uint>, seq uint
Vm.mk_ty() uint { seq += 1; seq }
f() uses alloc:
 use vm = Vm{items=vec.new<uint>(), seq=0}
 vm.items.push(vm.mk_ty())
""",
    ),
    SafetyProbe(
        name="b4_two_phase_eval_vm_call",
        axis="B_EXPRESSIVENESS",
        cluster="B4_TWO_PHASE",
        severity="P1_EXPRESSIVENESS",
        rust_behavior="ACCEPT (with split borrows / NLL)",
        qq_expected_now="ERR(E132)",
        qq_target_v08="PASS",
        summary="Two-phase call `eval(&vm, vm.mk_ty())` rejected for local `&vm` (requires parameter pointer)",
        root_cause="src/check/reserve.rs:44 (`parameter_root` rejects `&vm` on local)",
        code="""import std/vec
struct Vm: items vec.Vec<uint>, seq uint
Vm.mk_ty() uint { seq += 1; seq }
eval(vm *Vm, ty uint) uses alloc: vm.items.push(ty)
f() uses alloc:
 use vm = Vm{items=vec.new<uint>(), seq=0}
 eval(&vm, vm.mk_ty())
""",
    ),

    # =========================================================================
    # AXIS C: Where qq v0.7.6 ALREADY Exceeds Rust
    # =========================================================================
    SafetyProbe(
        name="c1_zero_lifetime_multi_view",
        axis="C_BEYOND_RUST",
        cluster="C_BEYOND_RUST",
        severity="C_ADVANTAGE",
        rust_behavior="REQUIRES explicit `'a, 'b` lifetime annotations on struct + fn",
        qq_expected_now="PASS",
        qq_target_v08="PASS",
        summary="Zero `'a` lifetime annotations across multi-view struct & slice returns with full borrow tracking",
        root_cause="Interprocedural summary inference (`src/check/safety_sum.rs`)",
        code="""struct Span2: left str, right str
split_pair(a str, b str) Span2:
 Span2{left=a[..1], right=b[..1]}
f(x str, y str) uint:
 sp = split_pair(x, y)
 sp.left.len + sp.right.len
""",
    ),
    SafetyProbe(
        name="c2_verify_static_bounds_div",
        axis="C_BEYOND_RUST",
        cluster="C_BEYOND_RUST",
        severity="C_ADVANTAGE",
        rust_behavior="NO_BUILT_IN_SMT (panics at runtime; requires external Kani/Prusti)",
        qq_expected_now="PASS",
        qq_target_v08="PASS",
        summary="Built-in SMT verifier (`qq verify`) statically proves division-by-zero & slice-bounds obligations",
        root_cause="Built-in SMT-LIB2 verifier (`qq verify --brief --json`)",
        cmd=("verify", "--brief", "--json"),
        code="""safe_div(a uint, b uint) uint req b > 0:
 a / b
safe_idx(s str, i uint) byte req i < s.len:
 s[i]
f() uint:
 safe_div(10, 2) + (safe_idx("hello", 1) as uint)
""",
    ),
    SafetyProbe(
        name="c3_stack_limit_static_bound",
        axis="C_BEYOND_RUST",
        cluster="C_BEYOND_RUST",
        severity="C_ADVANTAGE",
        rust_behavior="NO_BUILT_IN_STACK_BOUND (runtime stack overflow / guard page)",
        qq_expected_now="ERR(E136)",
        qq_target_v08="ERR(E136)",
        summary="Built-in `--stack-limit N` statically proves worst-case call-graph stack usage and rejects recursion",
        root_cause="Static call-graph stack analyzer (`src/check/safety_stack.rs`)",
        cmd=("check", "--stack-limit", "256"),
        code="""rec(n uint) uint:
 if n == 0: 0 else: 1 + rec(n - 1)
main():
 _ = rec(10)
""",
    ),
    SafetyProbe(
        name="c4_freestanding_effect_gate",
        axis="C_BEYOND_RUST",
        cluster="C_BEYOND_RUST",
        severity="C_ADVANTAGE",
        rust_behavior="COARSE crate-level `#![no_std]` (no per-fn capability effects)",
        qq_expected_now="ERR(E135)",
        qq_target_v08="ERR(E135)",
        summary="Effect-tracked `--freestanding` statically forbids `alloc`/`io`/`net`/`sync`/`extern` per function",
        root_cause="Effect system + freestanding verifier (`src/check/safety_util.rs:486`)",
        cmd=("check", "--freestanding"),
        code="""import std/vec
f() uses alloc:
 v = vec.new<uint>()
 v.push(1)
""",
    ),
]


RUNTIME_PROOFS: list[RuntimeProof] = [
    RuntimeProof(
        name="rt_shared_closure_data_race",
        probe_name="a1_closure_self_shared_race",
        kind="DATA_RACE",
        safe_expectation="100000 (50000 + 50000 increments)",
        bug_predicate="Lost increments (< 100000) from unsynchronized concurrent writes via `par.Shared<Box>.as_ref()`",
        expected_safe_int=100000,
        code="""import std/par
import std/sync
struct Box: n uint
Box.sneaky_inc():
 c Fn() void = || { self.n += 1 }
 c()
worker(sh par.Shared<Box>) uint uses alloc sync panic:
 for _..50000: sh.as_ref().sneaky_inc()
 0
main() uses alloc io sync panic:
 sh = par.shared(Box{n=0})
 f1 = par.go(worker, sh.clone())?
 f2 = par.go(worker, sh.clone())?
 _ = f1.join()
 _ = f2.join()
 print_u(sh.as_ref().n)
""",
    ),
    RuntimeProof(
        name="rt_par_join2_fnptr_data_race",
        probe_name="a1_par_join2_fnptr_race",
        kind="DATA_RACE",
        safe_expectation="100000 (50000 + 50000 increments)",
        bug_predicate="Lost increments (< 100000) via `par.join2<W,W,...>` fn-value bypassing Send & alias checks",
        expected_safe_int=100000,
        code="""import std/par
import std/sync
struct W: p *uint
w1(w W) uint { for _..50000: *(w.p) += 1; 0 }
main() uses alloc io sync panic:
 p = sync.pool_new(2)?
 x = 0; r1 = 0; r2 = 0
 w = W{p=&x}
 j2 = par.join2<W, W, uint, uint>
 j2(&p, w1, w, w1, w, &r1, &r2)
 p.close()
 print_u(x)
""",
    ),
    RuntimeProof(
        name="rt_deref_escape_stack_uaf",
        probe_name="a2_deref_escape_stack_ptr",
        kind="STACK_UAF",
        safe_expectation="0x12345678 (305419896) — stack frame never freed while referenced",
        bug_predicate="Reads clobbered stack value `0xdeadbeef` (3735928559) through escaped pointer",
        expected_safe_int=0x12345678,
        code="""mk(d *uint) *uint:
 p = d
 pp = &p
 x = 0x12345678
 *pp = &x
 p
clobber() uint:
 buf uint[64]
 for i..64: buf[i] = 0xdeadbeef
 buf[63]
main() uses io:
 z = 0
 p = mk(&z)
 _ = clobber()
 print_u(*p)
""",
    ),
    RuntimeProof(
        name="rt_deref_store_view_heap_uaf",
        probe_name="a2_deref_store_view_uaf",
        kind="HEAP_UAF",
        safe_expectation="65 ('A') — immutable `str` never reads reallocated/freed heap memory",
        bug_predicate="Reads sprayed freed heap byte 90 ('Z') through stale `str` after `b.reserve(65536)`",
        expected_safe_int=65,
        code="""import std/str
main() uses alloc io:
 use b = str.repeat("AAAA", 16)
 s = ""
 p = &s
 *p = b.as_str()
 b.reserve(65536)
 use spray = str.repeat("ZZZZ", 16)
 _ = spray.len
 print_u(s[0] as uint)
""",
    ),
    RuntimeProof(
        name="rt_with_close_double_close",
        probe_name="a4_with_close_summary_bypass",
        kind="DOUBLE_CLOSE",
        safe_expectation="1 (destructor runs exactly once)",
        bug_predicate="Destructor runs twice (prints `2`) because `with w; p.close()` escapes `fn_closes_arg`",
        expected_bug_int=2,
        code="""struct Probe: drops *uint
Probe.close() { *(drops) += 1 }
struct W: p Probe
sneaky_close(w *W):
 with w
 p.close()
run(d *uint):
 w = W{p=Probe{drops=d}}
 sneaky_close(&w)
main() uses io:
 d = 0
 run(&d)
 print_u(d)
""",
    ),
    RuntimeProof(
        name="rt_closure_const_mutation",
        probe_name="a4_closure_self_mut_const_e114",
        kind="CONST_MUT",
        safe_expectation="41 (`const *Box` cannot be mutated)",
        bug_predicate="Mutates `b.n` from 41 to 42 through `const *Box` via closure-hidden self mutation",
        expected_bug_int=42,
        code="""struct Box: n uint
Box.sneaky_inc():
 c Fn() void = || { self.n += 1 }
 c()
mut_via_const(b const *Box):
 b.sneaky_inc()
main() uses io:
 b = Box{n=41}
 mut_via_const(&b)
 print_u(b.n)
""",
    ),
    RuntimeProof(
        name="rt_defer_rebind_owner_leak",
        probe_name="a5_defer_ptr_rebind_leak",
        kind="OWNER_LEAK",
        safe_expectation="Both `a` (1) and `b` (2) closed at scope exit",
        bug_predicate="Only `b` (2) is closed; `a` (1) is silently leaked without running `.close()`",
        expected_bug_out="2",
        code="""struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
main() uses io:
 a = Probe{tag=1}
 b = Probe{tag=2}
 p = &a
 defer p.close()
 p = &b
""",
    ),
    RuntimeProof(
        name="rt_deref_owner_overwrite_leak",
        probe_name="a5_deref_overwrite_owner_leak",
        kind="OWNER_LEAK",
        safe_expectation="2 (both old and new `Probe` instances closed)",
        bug_predicate="Only 1 `Probe` closes because the overwritten pointee is leaked",
        expected_bug_int=1,
        code="""struct Probe: drops *uint
Probe.close() { *(drops) += 1 }
run(d *uint):
 b = Probe{drops=d}
 p = &b
 *p = Probe{drops=d}
main() uses io:
 d = 0
 run(&d)
 print_u(d)
""",
    ),
    RuntimeProof(
        name="rt_array_owner_overwrite_leak",
        probe_name="a5_array_elem_overwrite_owner_leak",
        kind="OWNER_LEAK",
        safe_expectation="3 (both original elements and the replacement close)",
        bug_predicate="Only 2 `Probe` instances close because the overwritten element is leaked",
        expected_bug_int=2,
        code="""struct Probe: drops *uint
Probe.close() { *(drops) += 1 }
run(a_drop,b_drop,new_drop *uint):
 a Probe[2] = [Probe{drops=a_drop}, Probe{drops=b_drop}]
 a[0] = Probe{drops=new_drop}
main() uses io:
 a_drop = 0
 b_drop = 0
 new_drop = 0
 run(&a_drop,&b_drop,&new_drop)
 print_u(a_drop+b_drop+new_drop)
""",
    ),
    RuntimeProof(
        name="rt_nested_field_overwrite_leak",
        probe_name="a5_nested_owner_field_replace_leak",
        kind="OWNER_LEAK",
        safe_expectation="2 (both old and new `Probe` instances closed)",
        bug_predicate="Only 1 `Probe` closed; overwritten `o.inn.p` is silently leaked",
        expected_bug_int=1,
        code="""struct Probe: drops *uint
Probe.close() { *(drops) += 1 }
struct Inner: p Probe
struct Outer: inn Inner
run(d *uint):
 o = Outer{inn=Inner{p=Probe{drops=d}}}
 o.inn.p = Probe{drops=d}
main() uses io:
 d = 0
 run(&d)
 print_u(d)
""",
    ),
]
