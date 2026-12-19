use crate::common::TempDir;

#[test]
fn trusted_allocations() {
    let dir = TempDir::with_std();
    let ph = "\
struct Pool:\n buf *byte\n used uint\n\
pool_new() Pool uses alloc: trust { Pool{buf=alloc(128) used=0} }\n\
Pool.take(n uint) []byte uses alloc:\n trust arena:\n  out = buf[used..used + n]\n  used += n\n  out\n\
Pool.reset(): used = 0\n\
Pool.close() uses alloc:\n trust:\n  if (buf as uint) != 0:\n   free(buf)\n   buf = 0 as *byte\n\
struct Holder: p Pool\n\
join2(sp *Pool, a []byte, b []byte) []byte uses alloc:\n _ = a.len + b.len\n sp.take(4)\n\
poke(sp *Pool, a []byte) uint:\n sp.reset()\n a.len\n";
    dir.rejects(
        "a",
        &format!("{ph}f() uint uses alloc:\n h = Holder{{p=pool_new()}}\n a = h.p.take(2)\n h.p.close()\n a.len\n"),
        "E130",
    );
    dir.rejects(
        "b",
        &format!("{ph}f() uint uses alloc:\n use sp = pool_new()\n a = sp.take(2)\n poke(&sp, a)\n"),
        "E132",
    );
    dir.rejects(
        "c",
        &format!("{ph}f() uint uses alloc:\n use sp = pool_new()\n a = sp.take(2)\n sp.reset()\n a.len\n"),
        "E130",
    );
    dir.accepts("ok", &format!("{ph}f() uint uses alloc:\n sp = pool_new()\n a = join2(&sp, sp.take(2), sp.take(2))\n n = a.len\n sp.close()\n n\n"));
}

#[test]
fn slice_provenance() {
    let dir = TempDir::with_std();
    // trust arena `&s[0]` propagation & non-arena mutation inside `bad_take`
    let ph = "\
struct Pool:\n buf *byte\n used uint\n\
pnew() Pool uses alloc: trust { Pool{buf=alloc(128) used=0} }\n\
Pool.take(n uint) []byte uses alloc:\n trust arena:\n  out = buf[used..used + n]\n  used += n\n  out\n\
Pool.reset(): used = 0\n\
Pool.bad_take(n uint) []byte uses alloc:\n reset()\n take(n)\n\
Pool.close() uses alloc:\n trust:\n  if (buf as uint) != 0:\n   free(buf)\n   buf = 0 as *byte\n";
    dir.rejects(
        "ref",
        &format!("{ph}f() byte uses alloc:\n use sp = pnew()\n s = sp.take(4)\n q = &s[0]\n sp.reset()\n *q\n"),
        "E130",
    );
    dir.rejects(
        "refc",
        &format!("{ph}f() byte uses alloc:\n sp = pnew()\n s = sp.take(4)\n q = &s[0]\n sp.close()\n *q\n"),
        "E130",
    );
    dir.rejects(
        "bad",
        &format!("{ph}f() uint uses alloc:\n use sp = pnew()\n a = sp.take(4)\n _ = sp.bad_take(4)\n a.len\n"),
        "E130",
    );
}

#[test]
fn pool_mutations() {
    let dir = TempDir::with_handles();
    // arena_mut precision & adversarial Pool cases
    let pool_hdr = "\
import std/vec
struct Pool:
 chunks vec.Vec<*byte>
 cur *byte
 used uint
struct Ctx:
 sp Pool
 n uint
pool_new() Pool:
 trust { Pool{chunks=vec.new<*byte>() cur=0 as *byte used=0} }
Pool.take(k uint) str uses alloc:
 trust arena:
  p = alloc(k + 1)
  chunks.push(p)
  cur = p
  used += k
  cur[0..k] as str
Pool.reset() uses alloc:
 for i..chunks.len:
  p = chunks[i]; trust { free(p) }
 trust { chunks.len = 0 }
 used = 0
Pool.close() uses alloc:
 reset()
 chunks.close()
bump_n(c *Ctx): c.n++
use_both(c *Ctx, s str) uint:
 c.n += s.len
 c.n
reset_p(a *Pool) uses alloc: a.reset()
take_both(s str, a *Pool) uint uses alloc:
 n = s.len
 a.reset()
 n
";
    dir.accepts("ar_sib", &format!("{pool_hdr}f() uint uses alloc:\n c = Ctx{{sp=pool_new() n=0}}\n s = c.sp.take(2)\n bump_n(&c)\n r = use_both(&c, s)\n c.sp.close()\n r\n"));
    dir.rejects(
        "ar_reset",
        &format!(
            "{pool_hdr}f() uint uses alloc:\n a = pool_new()\n s = a.take(2)\n a.reset()\n r = s.len\n a.close()\n r\n"
        ),
        "E130",
    );
    dir.rejects("ar_clear", &format!("{pool_hdr}f() uint uses alloc mem:\n a = pool_new()\n s = a.take(2)\n a.chunks.len = 0\n r = s.len\n a.close()\n r\n"), "E130");
    dir.rejects("ar_helper", &format!("{pool_hdr}f() uint uses alloc:\n a = pool_new()\n s = a.take(2)\n reset_p(&a)\n r = s.len\n a.close()\n r\n"), "E130");
    dir.rejects("ar_field_ptr", &format!("{pool_hdr}f() uint uses alloc:\n a = pool_new()\n s = a.take(2)\n p = &a.used\n *p = 0\n r = s.len\n a.close()\n r\n"), "E130");
    dir.rejects(
        "ar_both",
        &format!(
            "{pool_hdr}f() uint uses alloc:\n a = pool_new()\n s = a.take(2)\n r = take_both(s, &a)\n a.close()\n r\n"
        ),
        "E132",
    );
    dir.rejects("ar_fnptr", &format!("{pool_hdr}f() uint uses alloc:\n a = pool_new()\n s = a.take(2)\n fp = reset_p\n fp(&a)\n r = s.len\n a.close()\n r\n"), "E130");
}

#[test]
fn invalidation_and_escape() {
    let dir = TempDir::with_std();
    // Arena trust-returning uses alloc: survives subsequent allocations & E132, invalidated on .close() and E122 on use-return.
    let pool_hdr = "\
import std/vec
struct Pool:
 buf *byte
 used uint
pool_new() Pool uses alloc:
 trust { Pool{buf=alloc(128) used=0} }
Pool.take_slice(n uint) []byte uses alloc:
 trust arena:
  out = buf[used..used + n]
  used += n
  out
Pool.close() uses alloc:
 trust:
  if (buf as uint) != 0:
   free(buf)
   buf = 0 as *byte
join2(sp *Pool, a []byte, b []byte) []byte uses alloc:
 _ = a.len + b.len
 sp.take_slice(4)
";
    dir.accepts(
        "arena_ok",
        &format!(
            "{pool_hdr}\
f() uint uses alloc:
 sp = pool_new()
 a = join2(&sp, sp.take_slice(2), sp.take_slice(2))
 c = sp.take_slice(2)
 b = join2(&sp, a, c)
 n = a.len + b.len
 sp.close()
 n
"
        ),
    );
    dir.rejects(
        "arena_closed",
        &format!(
            "{pool_hdr}\
f() uint uses alloc:
 sp = pool_new()
 a = sp.take_slice(2)
 sp.close()
 a.len
"
        ),
        "E130",
    );
    dir.rejects(
        "arena_escape",
        &format!(
            "{pool_hdr}\
f() []byte uses alloc:
 use sp = pool_new()
 sp.take_slice(2)
"
        ),
        "E122",
    );
    dir.rejects(
        "vec_still_inv",
        &format!(
            "{pool_hdr}\
f() uint uses alloc:
 use v = vec.new<uint>()
 v.push(1)
 s = v.as_slice()
 v.push(2)
 s[0]
"
        ),
        "E130",
    );
}
