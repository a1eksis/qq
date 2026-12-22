mod analyze;
mod emit;
mod rt;

use crate::mir::{
    ExternTy, Inst, Local, MBinOp, MUnOp, MirFn, MirProgram, RuntimeFn, Term, count_defs,
    for_each_term_use, for_each_use, reachable_fns,
};
use crate::types::FnId;
use std::collections::BTreeSet;
use std::fmt::Write;
use std::path::Path;

#[derive(Default)]
pub(crate) struct Used {
    pub(crate) rt: BTreeSet<RuntimeFn>,
    floats: bool,
    f2i: bool,
    sdiv: bool,
    srem: bool,
    shrs: bool,
    mem: bool,
    vol_mem: bool,
    fallible: bool,
    has_trap: bool,
    rodata: bool,
    globals: bool,
    externs: BTreeSet<u32>,
}

impl Used {
    pub(crate) fn has(&self, rf: RuntimeFn) -> bool { self.rt.contains(&rf) }
    pub(crate) fn any(&self, rfs: &[RuntimeFn]) -> bool { rfs.iter().any(|rf| self.rt.contains(rf)) }
    pub(crate) fn need_args(&self) -> bool { self.any(&[RuntimeFn::ArgsLen, RuntimeFn::ArgPtr, RuntimeFn::ArgLen]) }
    pub(crate) fn need_cstr(&self) -> bool {
        use RuntimeFn::*;
        self.any(&[
            OpenFd, FileExists, RemoveFile, Mkdir, ChmodExec, RunProc, Getenv,
            TcpListen, TcpConnect, PathKind, ReadDir, Rename, RemoveDir, RealPath,
        ])
    }
}

fn scan_used(prog: &MirProgram, live: &[bool]) -> Used {
    use MBinOp as B;
    use MUnOp as U;
    let mut u = Used::default();
    for (i, f) in prog.fns.iter().enumerate() {
        if !live[i] {
            continue;
        }
        u.fallible |= f.fallible;
        for bb in &f.blocks {
            if matches!(bb.term, Term::Unreachable) {
                u.has_trap = true;
            }
            for inst in &bb.insts {
                match inst {
                    Inst::Runtime { func, .. } => { u.rt.insert(*func); }
                    Inst::GlobalAddr(..) => u.rodata = true,
                    Inst::GlobalDataAddr(..) => u.globals = true,
                    Inst::ExternCall { func, .. } => {
                        if u.externs.insert(func.0) && !u.floats {
                            let ex = &prog.externs[func.0 as usize];
                            u.floats = ex.params.iter().chain([&ex.ret]).any(|t| matches!(t, ExternTy::F32 | ExternTy::F64));
                        }
                    }
                    Inst::Trap { .. } => u.has_trap = true,
                    Inst::Bin { op, .. } => match op {
                        B::SDiv => u.sdiv = true,
                        B::SRem => u.srem = true,
                        B::ShrS => u.shrs = true,
                        B::FAdd32 | B::FSub32 | B::FMul32 | B::FDiv32 | B::FEq32 | B::FNe32
                        | B::FLt32 | B::FLe32 | B::FGt32 | B::FGe32 | B::FAdd64 | B::FSub64
                        | B::FMul64 | B::FDiv64 | B::FEq64 | B::FNe64 | B::FLt64 | B::FLe64
                        | B::FGt64 | B::FGe64 => u.floats = true,
                        _ => {}
                    },
                    Inst::Un { op, .. } => match op {
                        U::F64ToI64 | U::F64ToU64 | U::F32ToI64 | U::F32ToU64 => {
                            u.floats = true;
                            u.f2i = true;
                        }
                        U::Neg | U::BitNot | U::Sext8 | U::Sext16 | U::Sext32 | U::Zext8
                        | U::Zext16 | U::Zext32 => {}
                        _ => u.floats = true,
                    },
                    Inst::Load { volatile, .. } | Inst::Store { volatile, .. } => {
                        u.mem = true;
                        u.vol_mem |= *volatile;
                    }
                    _ => {}
                }
            }
        }
    }
    u.floats |= u.has(RuntimeFn::PrintF);
    u.has_trap |= u.any(&[RuntimeFn::Alloc, RuntimeFn::Realloc, RuntimeFn::RunProc, RuntimeFn::MutexNew, RuntimeFn::CondNew]) || u.need_cstr();
    u
}

fn emit_unit(prog: &MirProgram, live: &[bool], report_mode: bool, test_driver: bool) -> (String, Used) {
    let used = scan_used(prog, live);
    let ptr_params = compute_ptr_params(prog, live);
    let mut s = String::with_capacity(live.iter().filter(|&&b| b).count() * 256 + 2048);
    if report_mode { s.push_str("#ifdef _WIN32\n#include <fcntl.h>\n#include <io.h>\n#endif\n"); }
    emit_preamble(&mut s, prog, &used, report_mode, test_driver);
    emit_body(&mut s, prog, live, &ptr_params);
    (s, used)
}

pub fn emit_c(prog: &MirProgram, entry: Option<FnId>, report_mode: bool) -> String {
    let live = entry.map_or_else(|| vec![true; prog.fns.len()], |eid| reachable_fns(prog, &[eid]));
    let (mut s, used) = emit_unit(prog, &live, report_mode, false);
    if let Some(eid) = entry {
        s.push_str(if used.need_args() { "int main(int argc, char **argv) {\n qq_argc = argc; qq_argv = argv;\n" } else { "int main(void) {\n" });
        if report_mode { s.push_str(rt::REPORT_STDIO); }
        emit_entry_call(&mut s, prog, eid, report_mode, " ");
        s.push_str("}\n");
    }
    s
}

/// Emit a single C11 test-runner executable dispatching `argv[1]` (test index) for `qqc test --diff`.
pub fn emit_test_driver_c(prog: &MirProgram, entries: &[FnId]) -> String {
    let (mut s, used) = emit_unit(prog, &reachable_fns(prog, entries), true, true);
    s.push_str("int main(int argc, char **argv) {\n if (argc < 2) return 2;\n int idx = atoi(argv[1]);\n");
    s.push_str(rt::REPORT_STDIO);
    if used.need_args() { s.push_str(" qq_argc = argc - 2; qq_argv = argv + 2;\n"); }
    s.push_str(" switch (idx) {\n");
    for (i, &fid) in entries.iter().enumerate() {
        let _ = writeln!(s, "  case {i}: {{");
        emit_entry_call(&mut s, prog, fid, true, "   ");
        s.push_str("  }\n");
    }
    s.push_str("  default: return 3;\n }\n}\n");
    s
}

fn emit_preamble(s: &mut String, prog: &MirProgram, u: &Used, report_mode: bool, is_driver: bool) {
    use RuntimeFn::*;
    let need_pthread = u.any(&[
        ThreadSpawn, ThreadJoin, MutexNew, MutexFree, MutexLock, MutexUnlock,
        CondNew, CondFree, CondWait, CondSignal, CondBroadcast,
    ]);
    let posix = [
        (u.any(&[OpenFd, FdSetNonblock, TcpConnect]), "#include <fcntl.h>\n"),
        (u.any(&[WriteFd, ReadFd, CloseFd, FileExists, RemoveFile, RemoveDir, GetPid, CpuCount, TcpListen, TcpConnect]), "#include <unistd.h>\n"),
        (u.any(&[Mkdir, ChmodExec, PathKind, FileSize]), "#include <sys/stat.h>\n"),
        (u.has(ReadDir), "#include <dirent.h>\n"),
        (u.any(&[Rename, RealPath]), ""),
        (u.any(&[Mkdir, WriteFd, ReadFd, TcpAccept, TcpConnect, PollFds, RunProc, SleepNs]), "#include <errno.h>\n"),
        (u.has(RunProc), "#include <spawn.h>\n#include <sys/wait.h>\nextern char **environ;\n"),
        (u.any(&[ClockNs, UnixMs, SleepNs, TcpConnect, PollFds]), "#include <time.h>\n"),
        (need_pthread, "#include <pthread.h>\n"),
        (u.any(&[TcpListen, TcpLocalPort, TcpAccept, TcpConnect]), "#include <sys/socket.h>\n#include <netinet/in.h>\n#include <arpa/inet.h>\n"),
        (u.has(TcpConnect), "#include <netdb.h>\n"),
        (u.any(&[TcpConnect, PollFds]), "#include <poll.h>\n"),
        (u.has(WriteFd) && !u.any(&[TcpListen, TcpLocalPort, TcpAccept, TcpConnect]), "#ifndef __APPLE__\n#include <sys/socket.h>\n#endif\n"),
        (u.has(SysRandom), "#include <sys/random.h>\n"),
        (u.has(Sha256Block), "#if defined(__ARM_FEATURE_SHA2)\n#include <arm_neon.h>\n#endif\n"),
    ];
    let need_posix = posix.iter().any(|&(c, _)| c);
    if need_posix {
        s.push_str("#ifdef __APPLE__\n#define _DARWIN_C_SOURCE\n#else\n#define _XOPEN_SOURCE 700\n#define _DEFAULT_SOURCE\n#endif\n#define _POSIX_C_SOURCE 200809L\n#include <stdint.h>\n#include <string.h>\n#include <stdio.h>\n#include <stdlib.h>\n");
        for (cond, hdr) in posix {
            if cond { s.push_str(hdr); }
        }
    } else {
        // Header-free fast preamble under GCC/Clang avoids parsing ~2,000 stdlib header lines.
        let need_stdio = u.has_trap || u.has(PrintStr) || u.has(EprintStr) || report_mode || u.fallible;
        let need_cstr = u.need_cstr();
        s.push_str("#if defined(__GNUC__) || defined(__clang__)\n");
        if need_stdio { s.push_str("#include <stdio.h>\n"); }
        s.push_str(
            "typedef __UINT8_TYPE__ uint8_t; typedef __UINT16_TYPE__ uint16_t;\n\
             typedef __UINT32_TYPE__ uint32_t; typedef __UINT64_TYPE__ uint64_t;\n\
             typedef __INT8_TYPE__ int8_t; typedef __INT16_TYPE__ int16_t;\n\
             typedef __INT32_TYPE__ int32_t; typedef __INT64_TYPE__ int64_t;\n\
             typedef __SIZE_TYPE__ size_t; typedef __UINTPTR_TYPE__ uintptr_t;\n\
             #define memcpy __builtin_memcpy\n#define memmove __builtin_memmove\n#define memset __builtin_memset\n",
        );
        let decls = [
            (u.sdiv || u.srem || u.f2i || need_cstr, "#define INT64_MAX __INT64_MAX__\n#define INT64_MIN ((int64_t)-__INT64_MAX__-1)\n#define UINT64_MAX ((uint64_t)~0ULL)\n"),
            (u.has(Alloc) || need_cstr, "extern void *malloc(size_t);\n"),
            (u.has(Realloc), "extern void *realloc(void *, size_t);\n"),
            (u.has(Free) || need_cstr, "extern void free(void *);\n"),
            (u.has(Getenv), "extern char *getenv(const char *);\n"),
            (u.has(ArgLen) || u.has(Getenv), "#define strlen __builtin_strlen\n"),
            (u.has_trap || u.has(Exit), "extern _Noreturn void exit(int);\n"),
            (is_driver, "extern int atoi(const char *);\n"),
            (!need_stdio && u.any(&[PrintU, PrintI, PrintF]), "extern int printf(const char *, ...);\n"),
        ];
        for (cond, d) in decls {
            if cond { s.push_str(d); }
        }
        s.push_str("#else\n#include <stdint.h>\n#include <string.h>\n#include <stdio.h>\n#include <stdlib.h>\n#endif\n");
    }

    s.push_str("#if defined(__GNUC__) || defined(__clang__)\n#define QQ_COLD __attribute__((cold))\n#define QQ_MALLOC __attribute__((malloc))\n#define QQ_UNLIKELY(x) __builtin_expect(!!(x), 0)\n");
    if u.mem {
        s.push_str("typedef uint16_t qq_u16 __attribute__((aligned(1))); typedef uint32_t qq_u32 __attribute__((aligned(1))); typedef uint64_t qq_u64 __attribute__((aligned(1)));\n");
        if u.floats {
            s.push_str("typedef float qq_f32t __attribute__((aligned(1))); typedef double qq_f64t __attribute__((aligned(1)));\n");
        }
    }
    s.push_str("#else\n#define QQ_COLD\n#define QQ_MALLOC\n#define QQ_UNLIKELY(x) (x)\n");
    if u.mem {
        s.push_str("typedef uint16_t qq_u16; typedef uint32_t qq_u32; typedef uint64_t qq_u64;\n");
        if u.floats {
            s.push_str("typedef float qq_f32t; typedef double qq_f64t;\n");
        }
    }
    s.push_str("#endif\n");

    let trap_code = if report_mode {
        "QQ_COLD static _Noreturn void qq_trap(uint32_t c) { fflush(stdout); fprintf(stderr, \"\\x1eQQ_TRAP %u\\n\", c); exit(128 + (int)(c & 63)); }\n"
    } else {
        "QQ_COLD static _Noreturn void qq_trap(uint32_t c) { fflush(stdout); fprintf(stderr, \"qq trap 0x%x\\n\", c); exit(1); }\n"
    };
    let core = [
        (u.fallible, "typedef struct { uint64_t v; uint32_t e; } qq_res;\n"),
        (u.vol_mem, "#define QQ_VMEM(T, S) static inline uint64_t qq_vld##S(const void *p) { uintptr_t a=(uintptr_t)p; if (a % _Alignof(T) == 0) return *(const volatile T*)p; T x; memcpy(&x, p, sizeof(T)); return (uint64_t)x; } static inline void qq_vst##S(void *p, uint64_t val) { T x=(T)val; uintptr_t a=(uintptr_t)p; if (a % _Alignof(T) == 0) *(volatile T*)p=x; else memcpy(p, &x, sizeof(T)); }\nQQ_VMEM(uint8_t, 1) QQ_VMEM(uint16_t, 2) QQ_VMEM(uint32_t, 4) QQ_VMEM(uint64_t, 8)\n"),
        (u.has_trap, trap_code),
        (u.sdiv, "static inline uint64_t qq_sdiv(uint64_t a, uint64_t b) { int64_t sa=(int64_t)a, sb=(int64_t)b; return (sa==INT64_MIN && sb==-1) ? (uint64_t)INT64_MIN : (uint64_t)(sa / sb); }\n"),
        (u.srem, "static inline uint64_t qq_srem(uint64_t a, uint64_t b) { int64_t sa=(int64_t)a, sb=(int64_t)b; return (sa==INT64_MIN && sb==-1) ? 0ULL : (uint64_t)(sa % sb); }\n"),
        (u.shrs, "static inline uint64_t qq_shrs(uint64_t a, uint64_t b) { uint32_t k=(uint32_t)(b & 63); int64_t sa=(int64_t)a; return (uint64_t)(sa >= 0 ? (sa >> k) : ~((~sa) >> k)); }\n"),
        (u.floats, "static inline float qq_as_f32(uint64_t u) { uint32_t x=(uint32_t)u; float f; memcpy(&f, &x, 4); return f; }\nstatic inline uint64_t qq_u32f(float f) { uint32_t x; memcpy(&x, &f, 4); return (uint64_t)x; }\nstatic inline double qq_as_f64(uint64_t u) { double d; memcpy(&d, &u, 8); return d; }\nstatic inline uint64_t qq_u64f(double d) { uint64_t x; memcpy(&x, &d, 8); return x; }\n"),
        (u.f2i, "static inline uint64_t qq_as_f64_i64(double d) { if (d != d) return 0; if (d >= 0x1p63) return (uint64_t)INT64_MAX; if (d <= -0x1p63) return (uint64_t)INT64_MIN; return (uint64_t)(int64_t)d; }\nstatic inline uint64_t qq_as_f64_u64(double d) { if (d != d || d <= 0.0) return 0; if (d >= 0x1p64) return UINT64_MAX; return (uint64_t)d; }\n"),
    ];
    for (cond, code) in core {
        if cond { s.push_str(code); }
    }
    rt::emit_rt_helpers(s, u, report_mode);

    if u.rodata {
        s.push_str("static const _Alignas(16) uint8_t qq_rodata[]={");
        if prog.rodata.is_empty() {
            s.push('0');
        } else {
            for (i, &b) in prog.rodata.iter().enumerate() {
                if i > 0 && i.is_multiple_of(32) { s.push('\n'); }
                push_u8(s, b);
                s.push(',');
            }
        }
        s.push_str("};\n");
    }
    if prog.globals_size > 0 && u.globals {
        let _ = writeln!(s, "static _Alignas(16) uint8_t qq_globals[{}];", prog.globals_size);
    }
    if !u.externs.is_empty() {
        // Use private C identifiers to avoid collisions with libc declarations and macros.
        s.push_str("#ifdef __APPLE__\n#define QQ_SYM(s) __asm__(\"_\" s)\n#else\n#define QQ_SYM(s) __asm__(s)\n#endif\n");
    }
    for &i in &u.externs {
        let ex = &prog.externs[i as usize];
        let _ = write!(s, "extern {} qqx_{}(", emit::extern_repr(ex.ret).0, ex.id.0);
        if ex.params.is_empty() { s.push_str("void"); }
        for (pi, &ty) in ex.params.iter().enumerate() {
            if pi > 0 { s.push(','); }
            s.push_str(emit::extern_repr(ty).0);
        }
        s.push_str(") QQ_SYM(\"");
        for b in ex.link_name.bytes() {
            if b.is_ascii_alphanumeric() || b == b'_' { s.push(b as char); }
            else { let _ = write!(s, "\\{b:03o}"); }
        }
        s.push_str("\");\n");
    }
}

fn emit_body(s: &mut String, prog: &MirProgram, live: &[bool], ptr_params: &[Vec<bool>]) {
    for (i, f) in prog.fns.iter().enumerate() {
        if live[i] {
            emit::emit_sig(s, prog, f, &ptr_params[i]);
            s.push_str(";\n");
        }
    }
    for (i, f) in prog.fns.iter().enumerate() {
        if live[i] {
            emit::emit_fn(s, prog, f, ptr_params);
        }
    }
}

fn emit_entry_call(s: &mut String, prog: &MirProgram, fid: FnId, report_mode: bool, pad: &str) {
    if let Some(init) = prog.init_fn {
        let inf = &prog.fns[init.0 as usize];
        if inf.fallible {
            let _ = writeln!(s, "{pad}qq_res _ir = qq_f{}();", inf.id.0);
            if report_mode {
                let _ = writeln!(s, "{pad}if (_ir.e) {{ fflush(stdout); fprintf(stderr, \"\\x1eQQ_RET 0 %u\\n\", _ir.e); return 0; }}");
            } else {
                let _ = writeln!(s, "{pad}if (_ir.e) {{ fflush(stdout); fprintf(stderr, \"qq error 0x%08x\\n\", _ir.e); return 1; }}");
            }
        } else {
            let _ = writeln!(s, "{pad}qq_f{}();", inf.id.0);
        }
    }
    let ef = &prog.fns[fid.0 as usize];
    if ef.fallible {
        let _ = writeln!(s, "{pad}qq_res res = qq_f{}();", ef.id.0);
        if report_mode {
            let _ = writeln!(s, "{pad}fflush(stdout); fprintf(stderr, \"\\x1eQQ_RET %llu %u\\n\", (unsigned long long)res.v, res.e);\n{pad}return 0;");
        } else {
            let _ = writeln!(s, "{pad}if (res.e) {{ fflush(stdout); fprintf(stderr, \"qq error 0x%08x\\n\", res.e); return 1; }}");
            let _ = writeln!(s, "{pad}return {};", if ef.returns_val { "(int)(res.v & 255)" } else { "0" });
        }
    } else if ef.returns_val {
        let _ = writeln!(s, "{pad}uint64_t v = qq_f{}();", ef.id.0);
        if report_mode {
            let _ = writeln!(s, "{pad}fflush(stdout); fprintf(stderr, \"\\x1eQQ_RET %llu 0\\n\", (unsigned long long)v);\n{pad}return 0;");
        } else {
            let _ = writeln!(s, "{pad}return (int)(v & 255);");
        }
    } else {
        let _ = writeln!(s, "{pad}qq_f{}();", ef.id.0);
        if report_mode {
            let _ = writeln!(s, "{pad}fflush(stdout); fprintf(stderr, \"\\x1eQQ_RET 0 0\\n\");");
        }
        let _ = writeln!(s, "{pad}return 0;");
    }
}

/// Identify non-address-taken parameters used exclusively as dereferenced pointer bases (keeps `uint8_t *` provenance).
fn compute_ptr_params(prog: &MirProgram, live: &[bool]) -> Vec<Vec<bool>> {
    let mut addr_taken = vec![false; prog.fns.len()];
    for &fid in &prog.addr_taken_fns {
        if let Some(slot) = addr_taken.get_mut(fid.0 as usize) { *slot = true; }
    }
    let mut out: Vec<Vec<bool>> = prog.fns.iter().map(|f| vec![false; f.params.len()]).collect();
    let mut defs = Vec::new();
    for _ in 0..4 {
        let mut changed = false;
        for (fi, f) in prog.fns.iter().enumerate() {
            if !live[fi] || addr_taken[fi] || f.params.is_empty() { continue; }
            count_defs(f, &mut defs);
            for (pi, &p) in f.params.iter().enumerate() {
                if !out[fi][pi] && defs[p.0 as usize] == 1 && is_ptr_param(f, fi, pi, p, &defs, &out) {
                    out[fi][pi] = true;
                    changed = true;
                }
            }
        }
        if !changed { break; }
    }
    out
}

fn is_ptr_param(f: &MirFn, fi: usize, pi: usize, p: Local, defs: &[u32], known: &[Vec<bool>]) -> bool {
    let mut derived = vec![false; f.locals as usize];
    derived[p.0 as usize] = true;
    let mut bad = false;
    let mut deref = false;
    for bb in &f.blocks {
        for inst in &bb.insts {
            match inst {
                Inst::Load { addr, .. } if *addr == p => deref = true,
                Inst::Store { addr, val, .. } => {
                    if *addr == p { deref = true; }
                    if *val == p { bad = true; }
                }
                Inst::MemCopy { dst, src, len } => {
                    if *dst == p || *src == p { deref = true; }
                    if *len == p { bad = true; }
                }
                Inst::MemZero { dst, len } => {
                    if *dst == p { deref = true; }
                    if *len == p { bad = true; }
                }
                Inst::Runtime { func: RuntimeFn::Free | RuntimeFn::Realloc, args, .. } => {
                    if args.first() == Some(&p) { deref = true; }
                    if args.iter().skip(1).any(|&a| a == p) { bad = true; }
                }
                // MIR always puts the pointer base on the LHS of Add/Sub (avoids promoting byte indices).
                Inst::Bin { dst, op: MBinOp::Add | MBinOp::Sub, a, b } if *a == p && *b != p => {
                    derived[dst.0 as usize] = true;
                }
                Inst::Call { func, args, .. } if args.contains(&p) => {
                    for (ai, &a) in args.iter().enumerate() {
                        if a == p {
                            if func.0 as usize == fi && ai == pi { continue; }
                            if known.get(func.0 as usize).and_then(|v| v.get(ai)) == Some(&true) { deref = true; }
                            else { bad = true; }
                        }
                    }
                }
                Inst::Copy(d, a) if *a == p && defs[d.0 as usize] == 1 => {
                    derived[d.0 as usize] = true;
                }
                _ => for_each_use(inst, |u| if u == p { bad = true; }),
            }
            if bad { return false; }
        }
        for_each_term_use(&bb.term, |u| if u == p { bad = true; });
        if bad { return false; }
    }
    if deref { return true; }
    for _ in 0..3 {
        let mut changed = false;
        for inst in f.blocks.iter().flat_map(|b| &b.insts) {
            match inst {
                Inst::Copy(d, a) | Inst::Bin { dst: d, op: MBinOp::Add | MBinOp::Sub, a, .. }
                    if derived[a.0 as usize] && !derived[d.0 as usize] =>
                {
                    derived[d.0 as usize] = true;
                    changed = true;
                }
                _ => {}
            }
        }
        if !changed { break; }
    }
    f.blocks.iter().flat_map(|b| &b.insts).any(|inst| match inst {
        Inst::Load { addr, .. } | Inst::Store { addr, .. } => derived[addr.0 as usize],
        Inst::MemCopy { dst, src, .. } => derived[dst.0 as usize] || derived[src.0 as usize],
        Inst::MemZero { dst, .. } => derived[dst.0 as usize],
        Inst::Runtime { func: RuntimeFn::Free | RuntimeFn::Realloc, args, .. } => {
            args.first().is_some_and(|a| derived[a.0 as usize])
        }
        _ => false,
    })
}

pub(crate) fn u64_params(n: u32) -> String {
    if n == 0 { "void".into() } else { vec!["uint64_t"; n as usize].join(", ") }
}

pub(crate) fn push_u8(s: &mut String, b: u8) {
    if b >= 100 { s.push((b'0' + b / 100) as char); }
    if b >= 10 { s.push((b'0' + (b / 10) % 10) as char); }
    s.push((b'0' + b % 10) as char);
}

pub(crate) fn push_u64(s: &mut String, mut v: u64) {
    let mut buf = [0u8; 20];
    let mut i = 20;
    loop {
        i -= 1;
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 { break; }
    }
    for &c in &buf[i..] {
        s.push(c as char);
    }
}

pub(crate) struct TempBin { pub(crate) path: std::path::PathBuf }

impl Drop for TempBin {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        if let Some(dir) = self.path.parent() { let _ = std::fs::remove_dir(dir); }
    }
}

// Reserve the directory before linking. A recycled PID can match an older run.
pub(crate) fn compile_temp(c_src: &str, opt: &str, parent: &Path) -> Result<TempBin, String> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let dirs = &mut std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(dirs, 0o700);
    loop {
        let d = parent.join(format!("qq_link_{}_{}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)));
        if let Err(e) = dirs.create(&d) {
            if e.kind() == std::io::ErrorKind::AlreadyExists { continue; }
            return Err(format!("mkdir {}: {e}", d.display()));
        }
        let bin = TempBin { path: d.join("qq").with_extension(std::env::consts::EXE_EXTENSION) };
        link_c(c_src, &bin.path, opt)?;
        return Ok(bin);
    }
}

fn publish_output(staged: &Path, out_path: &Path) -> std::io::Result<()> {
    std::fs::rename(staged, out_path)
}

pub(crate) fn write_output(data: &[u8], out_path: &Path) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);
    let dir = out_path.parent().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "missing output file name")
    })?;
    let (tmp, mut file) = loop {
        let tmp = dir.join(format!(
            ".qq-output-{}-{}.tmp",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        match std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp) {
            Ok(file) => break (tmp, file),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    };
    let result = (|| {
        file.write_all(data)?;
        if let Ok(meta) = std::fs::symlink_metadata(out_path) && meta.file_type().is_file() {
            file.set_permissions(meta.permissions())?;
        }
        drop(file);
        publish_output(&tmp, out_path)
    })();
    if result.is_err() { let _ = std::fs::remove_file(&tmp); }
    result
}

pub fn compile_c_to_bin(c_src: &str, out_path: &Path, opt: &str) -> Result<(), String> {
    let _ = out_path.to_str().ok_or_else(|| format!("non-UTF-8 output path: {}", out_path.display()))?;
    // Stage beside the requested output so a failed link preserves the previous build.
    let dir = out_path.parent().ok_or("missing output file name")?;
    let bin = compile_temp(c_src, opt, dir)?;
    publish_output(&bin.path, out_path)
        .map_err(|e| format!("move {}: {e}", out_path.display()))
}

fn link_c(c_src: &str, link_path: &Path, opt: &str) -> Result<(), String> {
    let opt_flag = format!("-O{opt}");
    let mut args = vec![
        "-std=c11", &opt_flag, "-fno-strict-aliasing", "-ffp-contract=off", "-Wno-unused-label",
        "-Wno-unused-variable", "-Wno-unused-function", "-Wno-incompatible-pointer-types",
    ];
    #[cfg(target_os = "linux")] args.push("-pthread");
    #[cfg(target_os = "macos")] args.push("-Wl,-reproducible");
    let link_str = link_path.to_str().ok_or_else(|| format!("non-UTF-8 stage path: {}", link_path.display()))?;
    args.extend(["-x", "c", "-", "-o", link_str]);
    #[cfg(target_os = "linux")] args.push("-lm");
    let (ok, _, stderr) = crate::backend::run_cmd_with_stdin("clang", &args, c_src.as_bytes())?;
    if ok { Ok(()) } else { Err(format!("clang failed:\n{}", String::from_utf8_lossy(&stderr))) }
}
