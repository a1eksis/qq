mod common;

use common::{TempDir, check_dir_json, check_src_json, compile_src, run_all_backends, write_trust_std};
use qq::check::CheckOpts;
use qq::interp;
use std::process::Command;

fn err(dir: &TempDir, name: &str, body: &str, code: &str) {
    let p = dir.write(name, body);
    let (ok, json) = check_dir_json(dir, &p, CheckOpts::default());
    assert!(!ok && json.contains(code), "{name}: expected {code}, ok={ok} json={json}");
}

fn ok(dir: &TempDir, name: &str, body: &str) {
    let p = dir.write(name, body);
    let (pass, json) = check_dir_json(dir, &p, CheckOpts::default());
    assert!(pass, "{name} failed: {json}");
}

fn write_r5_std(dir: &TempDir) {
    write_trust_std(dir);
    let sync = format!(
        "{}\nstruct Mutex:\n h uint\nMutex.lock() uses sync: _ = h\nstruct Cond:\n h uint\nstruct Thread:\n h uint\nstruct WaitGroup:\n mu Mutex\n cv Cond\n n uint\n",
        common::MINI_SYNC
    );
    dir.write("std/sync.qq", &sync);
    dir.write("std/net.qq", "struct TcpStream:\n fd int\nstruct TcpListener:\n fd int\nstruct Poller:\n fd int\n");
    dir.write("std/async.qq", "import std/net\nstruct Runtime:\n poller net.Poller\n");
    dir.write("std/http.qq", "import std/str\nimport std/vec\nstruct Req:\n method str\n path str\n raw str.Buf\n headers vec.Vec<str>\nstruct Resp:\n status uint\n raw str.Buf\n headers vec.Vec<str>\n");
    dir.write("std/regex.qq", "import std/vec\nstruct Regex:\n ops vec.Vec<uint>\n");
}

#[test]
fn review5_c1_to_c4_std_invariants_and_defer() {
    let dir = TempDir::new("r5_c1_c4");
    write_r5_std(&dir);

    // C1: regex.Regex is a foreign std invariant struct
    err(&dir, "c1_re_lit.qq", "import std/regex\nimport std/vec\nf(): _ = regex.Regex{ops=vec.new<uint>()}\n", "E105");
    err(&dir, "c1_re_mut.qq", "import std/regex\nf(r *regex.Regex): r.ops.len = 9\n", "E105");

    // C2: method call on field of foreign std invariant struct requires MEM
    err(&dir, "c2_hdr.qq", "import std/http\nf(r *http.Resp) uses alloc: r.headers.push(\"x\")\n", "E105");
    err(&dir, "c2_wg.qq", "import std/sync\nf(wg *sync.WaitGroup) uses sync: wg.mu.lock()\n", "E105");
    ok(&dir, "c2_buf_ok.qq", "import std/str\nstruct Wrap: b str.Buf\nf() uses alloc:\n b = str.buf_new(); b.push(\"a\"); b.close()\n w = Wrap{b=str.buf_new()}; w.b.push(\"b\"); w.b.close()\n");

    // C3: defer executed LIFO at block exit / return / tail return / break / continue
    err(&dir, "c3_ret_tail.qq", "import std/vec\nbad(v *vec.Vec<uint>) []uint uses alloc:\n s = v.as_slice()\n defer: v.close()\n s\n", "E130");
    err(&dir, "c3_ret_exp.qq", "import std/vec\nbad(v *vec.Vec<uint>) []uint uses alloc:\n s = v.as_slice()\n defer: v.close()\n return s\n", "E130");
    err(&dir, "c3_ret_ptr.qq", "import std/vec\nbad(v *vec.Vec<uint>) *vec.Vec<uint> uses alloc:\n defer: v.close()\n v\n", "E123");
    err(&dir, "c3_ret_push.qq", "import std/vec\nbad(v *vec.Vec<uint>) []uint uses alloc:\n defer: v.push(1)\n v.as_slice()\n", "E130");
    ok(&dir, "c3_ret_len.qq", "import std/vec\ngood(v *vec.Vec<uint>) uint uses alloc:\n s = v.as_slice()\n defer: v.close()\n s.len\n");
    err(&dir, "c3_blk_close.qq", "import std/vec\nf() uses alloc:\n v = vec.new<uint>()\n if true:\n  defer: v.close()\n v.close()\n", "E123");
    ok(&dir, "c3_blk_ret_ok.qq", "import std/vec\nf(c bool) uses alloc:\n v = vec.new<uint>()\n if c:\n  defer: v.close()\n  return\n v.close()\n");
    err(&dir, "c3_use_after.qq", "import std/vec\nf() uses alloc:\n v = vec.new<uint>()\n defer: v.push(1)\n v.close()\n", "E123");
    err(&dir, "c3_drop_fn.qq", "import std/vec\ndrop_v(v *vec.Vec<uint>) uses alloc: v.close()\nf() uses alloc:\n v = vec.new<uint>()\n defer: drop_v(&v)\n v.close()\n", "E123");
    err(&dir, "c3_lifo.qq", "import std/vec\nf() uses alloc:\n v = vec.new<uint>()\n defer: _ = v.len\n defer: v.close()\n", "E123");
    err(&dir, "c3_arena.qq", "struct A: p *byte\nmk() A uses alloc: trust { A{p=alloc(16)} }\nA.dup() str uses alloc: trust arena { p[0..4] as str }\nA.close() uses alloc: trust { free(p) }\nf() byte uses alloc:\n a = mk()\n s = a.dup()\n if true:\n  defer: a.close()\n s[0]\n", "E130");
    err(&dir, "c3_brk.qq", "import std/vec\nf() uses alloc:\n v = vec.new<uint>()\n for i..2:\n  _ = i\n  defer: v.close()\n  break\n v.close()\n", "E123");
    err(&dir, "c3_cont.qq", "import std/vec\nf() uses alloc:\n v = vec.new<uint>()\n for i..2:\n  _ = i\n  defer: v.close()\n  continue\n", "E123");
    ok(&dir, "c3_loop_local_ok.qq", "import std/vec\nf() uses alloc:\n for i..2:\n  _ = i\n  v = vec.new<uint>()\n  defer: v.close()\n  if i == 0: continue\n");

    // C3 leak warning: defer drop_v suppresses E131
    let p_lk = dir.write("c3_leak_ok.qq", "import std/vec\ndrop_v(v *vec.Vec<uint>) uses alloc: v.close()\nf() uses alloc:\n v = vec.new<uint>()\n defer: drop_v(&v)\n");
    let (lp, lj) = check_dir_json(&dir, &p_lk, CheckOpts { warn_leaks: true, ..Default::default() });
    assert!(lp && !lj.contains("E131"), "defer drop_v should suppress E131: {lj}");

    // C4: recursive no_empty on struct literals (omitted fields) & uninitialized globals
    for (n, src) in [
        ("c4_w.qq", "import std/net\nstruct W: ln net.TcpListener\nf(): _ = W{}\n"),
        ("c4_part.qq", "import std/net\nstruct W: x uint, ln net.TcpListener\nf(): _ = W{x=1}\n"),
        ("c4_nest.qq", "import std/net\nstruct W: ln net.TcpListener\nstruct W2: w W\nf(): _ = W2{}\n"),
        ("c4_arr.qq", "import std/sync\nstruct W: ms sync.Mutex[2]\nf(): _ = W{}\n"),
        ("c4_enum.qq", "import std/net\nenum E: A(net.TcpListener), B\nstruct W: e E\nf(): _ = W{}\n"),
        ("c4_wg.qq", "import std/sync\nf(): _ = sync.WaitGroup{}\n"),
        ("c4_rt.qq", "import std/async\nf(): _ = async.Runtime{}\n"),
        ("c4_gw.qq", "import std/net\nstruct W: ln net.TcpListener\nmut g W = W{}\nf(): _ = 0\n"),
        ("c4_gum.qq", "import std/sync\nmut g sync.Mutex\nf(): _ = 0\n"),
        ("c4_gul.qq", "import std/net\nmut g net.TcpListener\nf(): _ = 0\n"),
        ("c4_guw.qq", "import std/net\nstruct W: ln net.TcpListener\nmut g W\nf(): _ = 0\n"),
    ] {
        err(&dir, n, src, "E105");
    }
    ok(&dir, "c4_given_ok.qq", "import std/net\nstruct W: x uint, ln net.TcpListener\nf(ln net.TcpListener): _ = W{x=1 ln=ln}\n");
}

#[test]
fn review5_c5_to_c9_and_h_m_l() {
    let dir = TempDir::new("r5_c5_l4");
    write_r5_std(&dir);

    // C5: is_param_alias_expr on if/elif/match/while/for bindings
    err(&dir, "c5_if.qq", "f(out ?**uint):\n x = 1\n if p = out: *p = &x\n", "E122");
    err(&dir, "c5_elif.qq", "f(c bool, out ?**uint):\n x = 1\n if c: _ = 0\n elif p = out: *p = &x\n", "E122");
    err(&dir, "c5_match.qq", "enum E: P(**uint), N\nf(e E):\n x = 1\n match e:\n  P(p): *p = &x\n  N: _ = 0\n", "E122");
    err(&dir, "c5_while.qq", "f(out ?**uint):\n x = 1\n while out as p:\n  *p = &x\n  break\n", "E122");
    err(&dir, "c5_for.qq", "f(ps []**uint):\n x = 1\n for p in ps: *p = &x\n", "E122");

    // C6: use p = q snapshots target at entry & runs on break/continue
    err(&dir, "c6_snap.qq", "import std/vec\nf() uses alloc:\n v1 = vec.new<uint>()\n v2 = vec.new<uint>()\n q = &v1\n if true:\n  use p = q\n  _ = p\n  q = &v2\n _ = v2.len\n v1.close()\n v2.close()\n", "E123");
    ok(&dir, "c6_snap_ok.qq", "import std/vec\nf() uses alloc:\n v1 = vec.new<uint>()\n v2 = vec.new<uint>()\n q = &v1\n if true:\n  use p = q\n  _ = p\n  q = &v2\n _ = v2.len\n v2.close()\n");
    err(&dir, "c6_brk.qq", "import std/vec\nf() uses alloc:\n v = vec.new<uint>()\n for i..2:\n  _ = i\n  use p = &v\n  _ = p\n  break\n v.close()\n", "E123");
    err(&dir, "c6_cont.qq", "import std/vec\nf() uses alloc:\n v = vec.new<uint>()\n for i..2:\n  _ = i\n  use p = &v\n  _ = p\n  continue\n", "E123");
    err(&dir, "c6_guard_brk.qq", "import std/vec\nf(c bool) uses alloc:\n v = vec.new<uint>()\n for i..2:\n  _ = i\n  use p = &v\n  _ = p\n  c else break\n v.close()\n", "E123");

    // C7: direct_mask expansion, IfaceCall closed-world union, FnPtr recursive owning wrapper
    err(&dir, "c7_dm_if.qq", "import std/vec\ndrop2(c bool, a *vec.Vec<uint>, b *vec.Vec<uint>) uses alloc: (if c: a else: b).close()\nf(c bool) uses alloc:\n a = vec.new<uint>(); b = vec.new<uint>()\n drop2(c, &a, &b)\n b.close()\n", "E123");
    err(&dir, "c7_dm_wrap.qq", "import std/vec\nstruct W: p *vec.Vec<uint>\ndrop_w(w *W) uses alloc: w.p.close()\ndrop_v(v *vec.Vec<uint>) uses alloc:\n w = W{p=v}\n drop_w(&w)\nf() uses alloc:\n v = vec.new<uint>()\n drop_v(&v)\n v.close()\n", "E123");
    err(&dir, "c7_iface_close.qq", "import std/vec\niface D: act(v *vec.Vec<uint>) uses alloc\nstruct S: x uint\nS.act(v *vec.Vec<uint>) uses alloc: v.close()\nf() uses alloc:\n s = S{x=0}\n d D = &s\n v = vec.new<uint>()\n d.act(&v)\n v.close()\n", "E123");
    ok(&dir, "c7_iface_safe.qq", "import std/vec\niface W: write(v *vec.Vec<uint>) uses alloc\nstruct S: x uint\nS.write(v *vec.Vec<uint>) uses alloc: v.push(x)\nf() uses alloc:\n s = S{x=1}\n w W = &s\n v = vec.new<uint>()\n w.write(&v)\n v.close()\n");
    err(&dir, "c7_fnptr_wrap.qq", "import std/vec\nstruct W: p *vec.Vec<uint>\nkill(w W) uses alloc: w.p.close()\nf() uses alloc:\n v = vec.new<uint>()\n fp = kill\n w = W{p=&v}\n fp(w)\n v.close()\n", "E123");

    // C8: mutating/closing method call on const *S rejected with E114; read-only allowed
    err(&dir, "c8_mut.qq", "struct S: x uint\nS.set(v uint): x = v\nf(p const *S): p.set(9)\n", "E114");
    err(&dir, "c8_close.qq", "import std/vec\nf(p const *vec.Vec<uint>) uses alloc: p.close()\n", "E114");
    ok(&dir, "c8_ro.qq", "struct S: x uint\nS.get() uint: x\nf(p const *S) uint: p.get()\n");
    ok(&dir, "c8_trust.qq", "struct S: x uint\nS.set(v uint): x = v\nf(p const *S): trust { p.set(9) }\n");

    // C9 & M3: Coalesce and Slice propagate const_arr_exprs
    err(&dir, "c9_qq.qq", "const K byte[4] = [1, 2, 3, 4]\nf(o ?byte[4]):\n b bytes = o ?? K\n _ = b\n", "E114");
    err(&dir, "m3_sl.qq", "const K byte[4] = [1, 2, 3, 4]\nf(c bool, a byte[4]):\n s = (if c: K else: a)[0..2]\n _ = s\n", "E114");

    // H1: return and escaping break/continue inside defer rejected with E116; inner loop break allowed
    err(&dir, "h1_ret.qq", "f():\n defer: return\n", "E116");
    err(&dir, "h1_brk.qq", "f():\n for i..2:\n  _ = i\n  defer: break\n", "E116");
    err(&dir, "h1_gbrk.qq", "f(c bool):\n for i..2:\n  _ = i\n  defer: c else break\n", "E116");
    ok(&dir, "h1_inner.qq", "f():\n defer:\n  for i..2:\n   if i == 1: break\n");

    // H3: taking address of packed struct field with align > 1 requires MEM
    err(&dir, "h3_packed.qq", "packed struct P: a byte, b uint\nf(p *P): _ = &p.b\n", "E105");
    ok(&dir, "h3_align1.qq", "packed struct P: a byte, b uint\nf(p *P): _ = &p.a\n");
    ok(&dir, "h3_trust.qq", "packed struct P: a byte, b uint\nf(p *P): trust { _ = &p.b }\n");

    // H4: E122 global escape for local &x passed to IfaceCall and FnPtr
    err(&dir, "h4_iface.qq", "mut G ?*uint = none\niface S: put(p *uint) uses mem\nstruct H: x uint\nH.put(p *uint) uses mem: G = p\nf() uses mem:\n h = H{x=0}; s S = &h; x = 1\n s.put(&x)\n", "E122");
    err(&dir, "h4_fnptr.qq", "mut G ?*uint = none\nstash(p *uint) uses mem: G = p\nf() uses mem:\n fp = stash; x = 1\n fp(&x)\n", "E122");
    err(&dir, "h4_fnptr_open.qq", "f(fp fn(*uint)):\n x = 1\n fp(&x)\n", "E122");

    // H6: reject ptr + ptr and ptr += ptr; allow ptr += int (byte offset) under uses mem
    err(&dir, "h6_add.qq", "f(p *byte, q *byte) uses mem: _ = p + q\n", "E116");
    err(&dir, "h6_adda.qq", "f(p *byte, q *byte) uses mem: p += q\n", "E116");
    let (_, _, hp) = compile_src("main() uint uses mem:\n a byte[4] = [10, 20, 30, 40]\n p = &a[0]\n p += 2\n v = *p as uint\n p -= 1\n v * 100 + (*p as uint)\n").unwrap();
    run_all_backends("r5_h6_ptr_addsub", &hp, 3020, None);

    // M5: aliasing []T / bytes args rejected with E132
    err(&dir, "m5_sl.qq", "import std/vec\ng(a []uint, b []uint): _ = a.len + b.len\nf() uses alloc:\n use v = vec.new<uint>()\n g(v.as_slice(), v.as_slice())\n", "E132");
    err(&dir, "m5_by.qq", "g(a bytes, b bytes): _ = a.len + b.len\nf():\n a byte[4] = [1, 2, 3, 4]\n s bytes = a\n g(s, s)\n", "E132");

    // L1: stmts_trust_kind scans loop cond/invs
    let (sm, chk, _) = compile_src("f() uint:\n i = 0\n while trust { i < 2 }:\n  i++\n i\n").unwrap();
    let _ = sm;
    assert!(chk.fns.iter().any(|f| f.name == "f" && f.has_trust), "L1: loop cond trust must set has_trust");

    // L2: Pattern::Or stack sizing
    let l2 = "struct B: d byte[4096]\nenum E: A(B), C(B), D\nmain(e E):\n match e:\n  A(x) | C(x): _ = x.d[0]\n  D: _ = 0\n";
    assert!(check_src_json(l2, CheckOpts { stack_limit: Some(2048), ..Default::default() }).contains("E136"));
}

#[test]
fn review5_m2_interp_cli_and_repro() {
    // M2: double-free, invalid free, realloc freed -> 0x20; free(0)/realloc(0,8) valid
    let (_, _, p_ok) = compile_src("main() uint uses alloc mem:\n free(0 as *byte)\n p = realloc(0 as *byte, 8)\n *p = 77 as byte\n v = *p as uint\n free(p)\n v\n").unwrap();
    assert_eq!(interp::run(&p_ok, p_ok.main_fn.unwrap()).value, 77);
    for (tag, src) in [
        ("dfree", "main() uses alloc mem:\n p = alloc(8); a = p as uint; free(p); free(a as *byte)\n"),
        ("ifree", "main() uses alloc mem:\n free(0x4000_2000 as *byte)\n"),
        ("rfree", "main() uses alloc mem:\n p = alloc(8); a = p as uint; free(p); _ = realloc(a as *byte, 16)\n"),
        ("rbad", "main() uses alloc mem:\n _ = realloc(0x4000_2000 as *byte, 16)\n"),
    ] {
        let (_, _, pr) = compile_src(src).unwrap();
        assert_eq!(interp::run(&pr, pr.main_fn.unwrap()).trapped, Some(0x20), "{tag}");
    }

    // M2: argv is read-only (writing traps 0x20)
    let (_, _, pa) = compile_src("main() uses io mem:\n s = arg(0)\n p = s.ptr as *byte\n *p = 65 as byte\n").unwrap();
    assert_eq!(interp::run_opts(&pa, pa.main_fn.unwrap(), &["hi".into()], false).trapped, Some(0x20));

    // M2: MemCopy/MemZero charge steps proportional to len >> 6
    let (_, _, ps1) = compile_src("main() uses alloc mem:\n p = alloc(65536)\n memzero(p, 65536)\n free(p)\n").unwrap();
    let r_big = interp::run(&ps1, ps1.main_fn.unwrap());
    assert!(r_big.trapped.is_none() && r_big.steps >= 1000, "steps={}", r_big.steps);

    // M2: CallIndirect exact sret_size mismatch traps 0x23
    let (_, _, psr) = compile_src("struct S24: a uint, b uint, c uint\nstruct S32: a uint, b uint, c uint, d uint\nmk32() S32: S32{a=1 b=2 c=3 d=4}\nmain() uint uses mem:\n p = mk32\n q = (p as uint) as fn() S24\n r = q()\n r.a\n").unwrap();
    assert_eq!(interp::run(&psr, psr.main_fn.unwrap()).trapped, Some(0x23));

    // #20: qqc run --stack-limit supported
    let dir = TempDir::new("r5_cli");
    let f = dir.write("big.qq", "main() byte:\n b byte[2048]\n b[0]\n");
    let o = Command::new(env!("CARGO_BIN_EXE_qq")).args(["run", "--stack-limit", "128"]).arg(&f).output().unwrap();
    let msg = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    assert!(!o.status.success() && msg.contains("E136"), "run --stack-limit: {msg}");
}

#[test]
fn followup_std_handles_and_field_method_collision() {
    let dir = TempDir::new("r5_fu");
    write_r5_std(&dir);
    dir.write("std/fs.qq", "import std/vec\nstruct File:\n fd int\nstruct DirList:\n raw str\n names vec.Vec<str>\n");
    dir.write("std/http.qq", "import std/net\nstruct Server:\n ln net.TcpListener\n");
    dir.write("std/sync.qq", &format!("{}\nstruct Mutex:\n h uint\nstruct Barrier:\n mu Mutex\n n uint\nstruct Once:\n state uint\n", common::MINI_SYNC));

    // Invariant (non-empty lit & field write) -> E105
    for (name, src) in [
        ("fs_lit.qq", "import std/fs\nf(): _ = fs.File{fd=3}\n"),
        ("fs_mut.qq", "import std/fs\nf(x *fs.File): x.fd = 4\n"),
        ("fs_emp.qq", "import std/fs\nf(): _ = fs.File{}\n"),
        ("fs_un.qq", "import std/fs\nf(): x fs.File\n"),
        ("fs_dl_lit.qq", "import std/fs\nimport std/vec\nf(): _ = fs.DirList{raw=\"a\" names=vec.new<str>()}\n"),
        ("fs_dl_mut.qq", "import std/fs\nf(d *fs.DirList): d.raw = \"b\"\n"),
        ("http_mut.qq", "import std/http\nimport std/net\nf(s *http.Server, l net.TcpListener): s.ln = l\n"),
        ("http_emp.qq", "import std/http\nf(): _ = http.Server{}\n"),
        ("http_un.qq", "import std/http\nf(): s http.Server\n"),
        ("bar_mut.qq", "import std/sync\nf(b *sync.Barrier): b.n = 2\n"),
        ("bar_emp.qq", "import std/sync\nf(): _ = sync.Barrier{}\n"),
        ("bar_un.qq", "import std/sync\nf(): b sync.Barrier\n"),
        ("once_lit.qq", "import std/sync\nf(): _ = sync.Once{state=1}\n"),
        ("once_mut.qq", "import std/sync\nf(o *sync.Once): o.state = 1\n"),
    ] {
        err(&dir, name, src, "E105");
    }
    ok(&dir, "once_emp_ok.qq", "import std/sync\nf(): _ = sync.Once{}\n");
    ok(&dir, "fs_dl_emp_ok.qq", "import std/fs\nf(): _ = fs.DirList{}\n");

    // Struct field / method name collision -> E116
    for (name, src) in [
        ("col_plain.qq", "struct A: pos uint\nA.pos(i uint): _ = i\n"),
        ("col_gen_s.qq", "struct G<T>: pos T\nG<T>.pos(): _ = 0\n"),
        ("col_gen_m.qq", "struct A: pos uint\nA.pos<T>(x T): _ = x\n"),
    ] {
        err(&dir, name, src, "E116");
    }
    ok(&dir, "col_ok.qq", "struct A: pos uint\nA.get_pos() uint: pos\n");
}

#[test]
fn open_fd_excl_and_interp_net() {
    let dir = TempDir::new("r5_net");
    let p_excl = dir.0.join("excl.txt");
    let p_s = p_excl.display().to_string();
    let p_rec = dir.0.join("rec.txt").display().to_string();

    // open_fd mode 4 (O_CREAT|O_EXCL): succeeds once, fails (-1) without truncating on second open; also recycle fds in 3..67
    let excl_src = format!(
        "main() uint uses io mem:\n\
        \x20p = \"{p_s}\"\n\
        \x20fd = open_fd(p, 4, 0)\n\
        \x20assert(fd >= (3 as int))\n\
        \x20msg = \"keep\"\n\
        \x20assert(write_fd(fd, msg.ptr, msg.len) == (4 as int))\n\
        \x20assert(close_fd(fd) == (0 as int))\n\
        \x20assert(open_fd(p, 4, 0) == (-1 as int))\n\
        \x20rfd = open_fd(p, 0, 0)\n\
        \x20buf byte[8]\n\
        \x20n = read_fd(rfd, &buf[0], 8)\n\
        \x20assert(close_fd(rfd) == (0 as int))\n\
        \x20assert(n == (4 as int) && buf[0] == 'k' && buf[3] == 'p')\n\
        \x20assert(remove_file(p) == (0 as int))\n\
        \x20for i..75:\n\
        \x20\x20_ = i\n\
        \x20\x20f = open_fd(\"{p_rec}\", 1, 0)\n\
        \x20\x20assert(f >= (3 as int) && f < (100 as int))\n\
        \x20\x20assert(close_fd(f) == (0 as int))\n\
        \x20assert(remove_file(\"{p_rec}\") == (0 as int))\n\
        \x201\n"
    );
    let (_, _, pm) = compile_src(&excl_src).unwrap();
    let ri = interp::run_opts(&pm, pm.main_fn.unwrap(), &[], true);
    assert!(ri.trapped.is_none() && ri.value == 1, "interp excl: {ri:?}");
    let c_bin = dir.0.join("excl_c");
    let c_src = qq::backend::c11::emit_c(&pm, pm.main_fn, true);
    qq::backend::c11::compile_c_to_bin(&c_src, &c_bin, "0").unwrap();
    let rc = qq::backend::run_bin_reported(&c_bin, &[]).unwrap();
    assert!(rc.trapped.is_none() && rc.value == 1, "c11 excl: {rc:?}");

    // Interp networking sandbox: !allow_os traps 0x24
    for (tag, body) in [
        ("listen", "_ = tcp_listen(\"127.0.0.1\", 0)"),
        ("port", "_ = tcp_local_port(100 as int)"),
        ("accept", "_ = tcp_accept(100 as int)"),
        ("conn", "_ = tcp_connect(\"127.0.0.1\", 1)"),
        ("nb", "_ = fd_set_nonblock(0 as int, true)"),
        ("poll", "fds int[1]; ev uint[1]; rev uint[1]; _ = poll_fds(&fds[0], &ev[0], &rev[0], 1, 0 as int)"),
    ] {
        let s = format!("main() uses net mem:\n {body}\n");
        let (_, _, p) = compile_src(&s).unwrap();
        assert_eq!(interp::run_opts(&p, p.main_fn.unwrap(), &[], false).trapped, Some(0x24), "{tag}");
    }

    // Interp networking round-trip + invalid poll fd + fd_set_nonblock(0, true) == -1
    let net_src = "\
main() uint uses io net mem:
 assert(fd_set_nonblock(0 as int, true) == (-1 as int))
 assert(fd_set_nonblock(3 as int, true) == (-1 as int))
 assert(tcp_listen(\"127.0.0.1\", 70000) == (-1 as int))
 assert(tcp_listen(\"localhost\", 0) == (-1 as int))
 ln = tcp_listen(\"127.0.0.1\", 0)
 assert(ln >= (100 as int))
 port = tcp_local_port(ln)
 assert(port > (0 as int))
 assert(fd_set_nonblock(ln, true) == (0 as int))
 assert(tcp_accept(ln) == (-1 as int))
 cli = tcp_connect(\"127.0.0.1\", port as uint)
 assert(cli >= (100 as int))
 fds int[3] = [ln, 150 as int, -1 as int]
 ev uint[3] = [1, 1, 1]
 rev uint[3]
 rc = poll_fds(&fds[0], &ev[0], &rev[0], 3, 2000 as int)
 assert(rc >= (1 as int) && (rev[1] == 4) && (rev[2] == 0))
 fds2 int[1] = [ln]
 ev2 uint[1] = [1]
 rev2 uint[1]
 assert(poll_fds(&fds2[0], &ev2[0], &rev2[0], 1, 2000 as int) == (1 as int) && (rev2[0] & 1) == 1)
 srv = tcp_accept(ln)
 assert(srv >= (100 as int))
 assert(fd_set_nonblock(srv, false) == (0 as int))
 msg = \"ping\"
 assert(write_fd(cli, msg.ptr, msg.len) == (4 as int))
 buf byte[8]
 assert(read_fd(srv, &buf[0], 8) == (4 as int) && buf[0] == 'p' && buf[3] == 'g')
 assert(close_fd(cli) == (0 as int))
 assert(close_fd(srv) == (0 as int))
 assert(close_fd(ln) == (0 as int))
 assert(close_fd(ln) == (-1 as int))
 7
";
    let (_, _, pn) = compile_src(net_src).unwrap();
    let rn = interp::run_opts(&pn, pn.main_fn.unwrap(), &[], true);
    assert!(rn.trapped.is_none() && rn.value == 7, "interp net: {rn:?}");

    // PollFds cap n > 256 and MAX_SOCKS = 64 overflow both trap 0x22
    let (_, _, pc) = compile_src("main() uses net mem:\n fds int[1]; ev uint[1]; rev uint[1]; _ = poll_fds(&fds[0], &ev[0], &rev[0], 257, 0 as int)\n").unwrap();
    assert_eq!(interp::run_opts(&pc, pc.main_fn.unwrap(), &[], true).trapped, Some(0x22));
    let (_, _, pmx) = compile_src("main() uses net:\n for i..65:\n  _ = i\n  _ = tcp_listen(\"127.0.0.1\", 0)\n").unwrap();
    assert_eq!(interp::run_opts(&pmx, pmx.main_fn.unwrap(), &[], true).trapped, Some(0x22));
}

#[test]
fn fail_closed_std_pod_and_miri_heap() {
    let dir = TempDir::new("r5_miri");
    write_r5_std(&dir);
    dir.write("std/crypto.qq", "struct Sha256: n uint\n");
    dir.write("std/json.qq", "struct Parser: src str, pos uint\n");
    dir.write("std/time.qq", "struct Dur: ns uint\n");
    dir.write("std/http.qq", "struct Header: name_off, name_len uint\n");
    dir.write("std/h2.qq", "struct H2Conn: fd int\nstruct Setting: id, val uint\n");

    for (name, src) in [
        ("sha_lit.qq", "import std/crypto\nf(): _ = crypto.Sha256{n=99}\n"),
        ("sha_mut.qq", "import std/crypto\nf(s *crypto.Sha256): s.n = 99\n"),
        ("json_lit.qq", "import std/json\nf(): _ = json.Parser{src=\"a\" pos=99}\n"),
        ("json_mut.qq", "import std/json\nf(p *json.Parser): p.pos = 99\n"),
        ("h2_emp.qq", "import std/h2\nf(): _ = h2.H2Conn{}\n"),
        ("h2_un.qq", "import std/h2\nf(): c h2.H2Conn\n"),
    ] {
        err(&dir, name, src, "E105");
    }
    ok(&dir, "pod_ok.qq", "import std/time\nimport std/http\nimport std/h2\nf() uint:\n d = time.Dur{ns=5}\n d.ns = 6\n h = http.Header{name_off=1 name_len=2}\n s = h2.Setting{id=3 val=4}\n d.ns + h.name_off + s.val\n");

    // Miri-style heap UAF / exact-byte OOB / shrink UAF / redzone OOB (all trap 0x20)
    for (tag, body) in [
        ("uaf_r", "p = alloc(8); a = p as uint; free(p); *(a as *byte) as uint"),
        ("uaf_w", "p = alloc(8); a = p as uint; free(p); *(a as *byte) = 1 as byte; 0"),
        ("oob_1", "p = alloc(4); v = p[4] as uint; free(p); v"),
        ("oob_16_rz", "p = alloc(16); q = alloc(16); v = p[16] as uint; free(p); free(q); v"),
        ("shrink_uaf", "p = alloc(16); p = realloc(p, 4); v = p[8] as uint; free(p); v"),
        ("alloc0_r", "p = alloc(0); v = *p as uint; free(p); v"),
    ] {
        let s = format!("main() uint uses alloc mem:\n {body}\n");
        let (_, _, pr) = compile_src(&s).unwrap();
        assert_eq!(interp::run(&pr, pr.main_fn.unwrap()).trapped, Some(0x20), "{tag}");
    }

    // Valid alloc / realloc shrink+grow (in-place + move) / free / reuse still passes
    let ok_src = "\
main() uint uses alloc mem:
 p = alloc(16)
 for i..16: p[i] = (i + 1) as byte
 p = realloc(p, 4)
 assert(p[0] == 1 && p[3] == 4)
 p = realloc(p, 12)
 p[11] = 77 as byte
 p = realloc(p, 128)
 assert(p[0] == 1 && p[3] == 4 && p[11] == 77)
 p[127] = 99 as byte
 free(p)
 q = alloc(16)
 q[0] = 42 as byte
 v = q[0] as uint
 free(q)
 v
";
    let (_, _, po) = compile_src(ok_src).unwrap();
    let ro = interp::run(&po, po.main_fn.unwrap());
    assert!(ro.trapped.is_none() && ro.value == 42, "heap ok: {ro:?}");
}
