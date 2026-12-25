use super::Used;
use crate::mir::{Inst, MUnOp, MirFn, MirProgram, RuntimeFn};

fn is_std_sqrt_f64(f: &MirFn) -> bool {
    if f.params.len() != 1 || f.fallible || !f.returns_val || f.has_sret { return false; }
    if f.name != "math_sqrt" && !(f.name.starts_with("std_math") && f.name.ends_with("_sqrt")) { return false; }
    let (mut has_magic, mut has_umulh) = (false, false);
    for inst in f.blocks.iter().flat_map(|b| &b.insts) {
        match inst {
            Inst::Const(_, 0x1ff7_5800_0000_0000) => has_magic = true,
            Inst::Runtime { func: RuntimeFn::Umulh, .. } => has_umulh = true,
            _ => {}
        }
    }
    has_magic && has_umulh
}

/// Returns `2` for `std/math.sqrt` (`f64`), `1` for `std/math.sqrt_f32` (`f32`), or `0`.
pub(super) fn std_sqrt_kind(prog: &MirProgram, f: &MirFn) -> u8 {
    if is_std_sqrt_f64(f) { return 2; }
    if f.params.len() != 1 || f.fallible || !f.returns_val || f.has_sret { return 0; }
    if f.name != "math_sqrt_f32" && !(f.name.starts_with("std_math") && f.name.ends_with("_sqrt_f32")) { return 0; }
    let (mut f32_64, mut f64_32, mut calls_sqrt, mut has_magic, mut has_umulh) = (false, false, false, false, false);
    for inst in f.blocks.iter().flat_map(|b| &b.insts) {
        match inst {
            Inst::Un { op: MUnOp::F32ToF64, .. } => f32_64 = true,
            Inst::Un { op: MUnOp::F64ToF32, .. } => f64_32 = true,
            Inst::Call { func, .. } if prog.fns.get(func.0 as usize).is_some_and(is_std_sqrt_f64) => calls_sqrt = true,
            Inst::Const(_, 0x1ff7_5800_0000_0000) => has_magic = true,
            Inst::Runtime { func: RuntimeFn::Umulh, .. } => has_umulh = true,
            _ => {}
        }
    }
    u8::from(f32_64 && f64_32 && (calls_sqrt || (has_magic && has_umulh)))
}

/// C helper name for every `RuntimeFn` whose call is `name(int_args...)`.
pub(crate) fn rt_helper_name(func: RuntimeFn) -> &'static str {
    use RuntimeFn::*;
    match func {
        WriteFd => "qq_write_fd",
        ReadFd => "qq_read_fd",
        OpenFd => "qq_open_fd",
        FileSize => "qq_file_size",
        TruncateFd => "qq_truncate_fd",
        FileSync => "qq_file_sync",
        SeekFd => "qq_seek_fd",
        PreadFd => "qq_pread_fd",
        PwriteFd => "qq_pwrite_fd",
        Stat => "qq_stat",
        FileExists => "qq_file_exists",
        RemoveFile => "qq_remove_file",
        Mkdir => "qq_mkdir",
        ChmodExec => "qq_chmod_exec",
        ArgPtr => "qq_arg_ptr",
        ArgLen => "qq_arg_len",
        RunProc => "qq_run_proc",
        Getenv => "qq_getenv",
        UnixMs => "qq_unix_ms",
        ClockMs => "qq_clock_ms",
        SignalInstall => "qq_signal_install",
        SignalTake => "qq_signal_take",
        Exit => "qq_exit",
        AtomicLoad => "qq_at_ld",
        AtomicStore => "qq_at_st",
        AtomicAdd => "qq_at_add",
        AtomicSub => "qq_at_sub",
        AtomicXchg => "qq_at_xchg",
        AtomicCas => "qq_cas",
        ThreadSpawn => "qq_tspawn",
        ThreadJoin => "qq_tjoin",
        SleepNs => "qq_sleep_ns",
        CpuCount => "qq_cpu_count",
        MutexNew => "qq_mnew",
        MutexFree => "qq_mfree",
        MutexLock => "qq_mlock",
        MutexUnlock => "qq_munlock",
        CondNew => "qq_cnew",
        CondFree => "qq_cfree",
        CondWait => "qq_cwait", CondWaitTimeout => "qq_cwait_timeout",
        CondSignal => "qq_csig",
        CondBroadcast => "qq_cbcast",
        TcpListen => "qq_tcp_listen",
        TcpLocalPort => "qq_tcp_port",
        TcpAccept => "qq_tcp_accept",
        TcpConnect => "qq_tcp_conn",
        FdSetNonblock => "qq_set_nb",
        PollFds => "qq_poll", Reactor => "qq_reactor",
        PathKind => "qq_path_kind",
        ReadDir => "qq_read_dir",
        FsAt => "qq_fs_at",
        Rename => "qq_rename",
        RemoveDir => "qq_rmdir",
        RealPath => "qq_realpath",
        GetPid => "qq_getpid",
        Crc32U8 => "qq_crc32_u8",
        Crc32U32 => "qq_crc32_u32",
        Crc32U64 => "qq_crc32_u64",
        Popcnt => "qq_popcnt",
        Clz => "qq_clz",
        Ctz => "qq_ctz",
        Bswap32 => "qq_bswap32",
        Bswap64 => "qq_bswap64",
        Umulh => "qq_umulh",
        SysRandom => "qq_sys_random",
        HashSeed => "qq_hash_seed",
        AsmU32 => "qq_asm_u32",
        Sha256Block => "qq_sha256_block",
        _ => unreachable!(),
    }
}

// Compare bytes as written. Windows text mode would insert CR before each LF.
pub(super) const REPORT_STDIO: &str = "\
#ifdef _WIN32
 if (_setmode(_fileno(stdout), _O_BINARY) == -1 || _setmode(_fileno(stderr), _O_BINARY) == -1) return 2;
#endif
";

pub(super) fn emit_entry_error(s: &mut String, prog: &MirProgram, fid: crate::types::FnId, pad: &str) {
    use std::fmt::Write;
    let _ = writeln!(s, "{pad}if (res.e) {{ fflush(stdout); switch (res.e) {{");
    if prog.main_fn == Some(fid) {
        for code in &prog.main_errors {
            let Some(name) = prog.err_tags.get(code) else { continue };
            let _ = writeln!(s, "{pad} case {code}u: fputs(\"qq error: {name}\\n\", stderr); break;");
        }
    }
    let _ = writeln!(s, "{pad} default: fprintf(stderr, \"qq error 0x%08x\\n\", res.e);\n{pad}}} return 1; }}");
}

pub(crate) fn emit_rt_helpers(s: &mut String, u: &Used, report_mode: bool, library: bool) {
    use RuntimeFn::*;
    let write_fd = u.has(WriteFd);
    let exit_code = if report_mode {
        "QQ_COLD static _Noreturn void qq_exit(uint64_t c) { fflush(stdout); fprintf(stderr, \"\\x1eQQ_RET %llu 0\\n\", (unsigned long long)c); exit(0); }\n"
    } else {
        "QQ_COLD static _Noreturn void qq_exit(uint64_t c) { exit((int)(c & 255)); }\n"
    };
    let table = [
        (u.has(Alloc), "static inline QQ_MALLOC uint8_t *qq_alloc(uint64_t n) { if (QQ_UNLIKELY(n > ((uint64_t)((size_t)-1) >> 1))) qq_trap(0x12); void *p = malloc((size_t)(n ? n : 1)); if (QQ_UNLIKELY(!p)) qq_trap(0x12); return (uint8_t*)p; }\n"),
        (u.has(Realloc), "static inline uint8_t *qq_realloc(uint8_t *p, uint64_t n) { if (QQ_UNLIKELY(n > ((uint64_t)((size_t)-1) >> 1))) qq_trap(0x12); void *q = realloc(p, (size_t)(n ? n : 1)); if (QQ_UNLIKELY(!q)) qq_trap(0x12); return (uint8_t*)q; }\n"),
        (u.need_cstr(), "static char *qq_cstr(uint64_t p, uint64_t n) { if (QQ_UNLIKELY(n == UINT64_MAX)) qq_trap(0x12); char *r = (char*)malloc((size_t)n + 1); if (QQ_UNLIKELY(!r)) qq_trap(0x12); if (n) memcpy(r, (const void*)(uintptr_t)p, (size_t)n); r[n] = 0; return r; }\n"),
        (write_fd, "static uint64_t qq_write_fd(uint64_t fd, uint64_t p, uint64_t n) { if (fd > INT32_MAX) return UINT64_MAX; if (fd == 1) fflush(stdout); else if (fd == 2) fflush(stderr); if (!n) return 0; ssize_t r;\n"),
        // Libraries share the host's SIGPIPE disposition. Linux executables start with write.
        // Keep one cache line of hints for repeated descriptors and retry on socket reuse.
        (write_fd && library, "#if !defined(SO_NOSIGPIPE) && defined(MSG_NOSIGNAL)\n"),
        (write_fd && !library, "#if defined(__linux__) && defined(MSG_NOSIGNAL)\n struct hint { unsigned key; int sock; }; static _Thread_local struct hint hints[8]; struct hint *h = &hints[fd % 8]; unsigned key = (unsigned)fd + 1;\n if (h->key != key) { h->key = key; h->sock = 0; } else if (!h->sock) { struct stat st; h->sock = !fstat((int)fd, &st) && S_ISSOCK(st.st_mode) ? 1 : -1; }\n if (h->sock > 0) {\n"),
        (write_fd, " do { r = send((int)fd, (const void*)(uintptr_t)p, (size_t)n, MSG_NOSIGNAL); } while (r < 0 && errno == EINTR); if (r >= 0 || errno != ENOTSOCK) return (uint64_t)(int64_t)r;\n"),
        (write_fd && !library, " h->sock = -1; }\n"),
        (write_fd, "#endif\n do { r = write((int)fd, (const void*)(uintptr_t)p, (size_t)n); } while (r < 0 && errno == EINTR); return (uint64_t)(int64_t)r; }\n"),
        (u.has(ReadFd), "static uint64_t qq_read_fd(uint64_t fd, uint64_t p, uint64_t n) { if (fd > INT32_MAX) return UINT64_MAX; if (!n) return 0; ssize_t r; do { r = read((int)fd, (void*)(uintptr_t)p, (size_t)n); } while (r < 0 && errno == EINTR); return (uint64_t)(int64_t)r; }\n"),
        (u.has(OpenFd), "#ifndef O_EXCL\n#ifdef _WIN32\n#define O_EXCL 0x0400\n#elif defined(__APPLE__)\n#define O_EXCL 0x0800\n#else\n#define O_EXCL 0x0080\n#endif\n#endif\nstatic uint64_t qq_open_fd(uint64_t p, uint64_t n, uint64_t fl, uint64_t m) { int of = fl==0?O_RDONLY:fl==1?(O_WRONLY|O_CREAT|O_TRUNC):fl==2?(O_RDWR|O_CREAT):fl==3?(O_WRONLY|O_CREAT|O_APPEND):fl==4?(O_WRONLY|O_CREAT|O_EXCL):fl==5?O_RDWR:-1; if (of < 0) return UINT64_MAX;\n#ifdef O_CLOEXEC\n of |= O_CLOEXEC;\n#elif defined(_O_NOINHERIT)\n of |= _O_NOINHERIT;\n#endif\n char *r = qq_cstr(p, n); int fd = open(r, of, (mode_t)(m ? m : 0644)); free(r);\n#if !defined(O_CLOEXEC) && defined(F_SETFD) && defined(FD_CLOEXEC)\n if (fd >= 0 && fcntl(fd, F_SETFD, FD_CLOEXEC) != 0) { close(fd); return UINT64_MAX; }\n#endif\n return (uint64_t)(int64_t)fd; }\n"),
        (u.has(FileSize), "static uint64_t qq_file_size(uint64_t fd) { if (fd > INT32_MAX) return UINT64_MAX; struct stat st; if (fstat((int)fd, &st) != 0 || !S_ISREG(st.st_mode)) return UINT64_MAX; return (uint64_t)(int64_t)st.st_size; }\n"),
        (u.has(TruncateFd), "static uint64_t qq_truncate_fd(uint64_t fd, uint64_t n) { if (fd > INT32_MAX || n > INT64_MAX) return UINT64_MAX;\n#ifdef _WIN32\n return _chsize_s((int)fd, (int64_t)n) ? UINT64_MAX : 0;\n#else\n if ((uint64_t)(off_t)n != n) return UINT64_MAX; int r; do { r = ftruncate((int)fd, (off_t)n); } while (r < 0 && errno == EINTR); return (uint64_t)r;\n#endif\n}\n"),
        (u.has(FileSync), "static uint64_t qq_file_sync(uint64_t fd, uint64_t data_only) { if (fd > INT32_MAX) return UINT64_MAX; int r; do {\n#if defined(_WIN32)\n r = _commit((int)fd);\n#elif defined(__linux__) || defined(__FreeBSD__)\n r = data_only ? fdatasync((int)fd) : fsync((int)fd);\n#else\n (void)data_only; r = fsync((int)fd);\n#endif\n } while (r < 0 && errno == EINTR); return (uint64_t)(int64_t)r; }\n"),
        (u.has(SeekFd), "static uint64_t qq_seek_fd(uint64_t fd, uint64_t off, uint64_t whence) { if (fd > INT32_MAX || whence > 2) return UINT64_MAX; off_t r = lseek((int)fd, (off_t)(int64_t)off, (int)whence); return (uint64_t)(int64_t)r; }\n"),
        (u.has(Stat), "static uint64_t qq_stat(uint64_t kind, uint64_t a0, uint64_t a1, uint64_t out) { struct stat st; int rc; if (kind) { char *p = qq_cstr(a0, a1); rc = stat(p, &st); free(p); } else if (a0 > INT32_MAX) return UINT64_MAX; else rc = fstat((int)a0, &st); if (!out || rc != 0 || st.st_size < 0) return UINT64_MAX; uint64_t v[3] = {(uint64_t)st.st_size, (uint64_t)(int64_t)st.st_mtime, (uint64_t)st.st_mode}; memcpy((void*)(uintptr_t)out, v, sizeof(v)); return 0; }\n"),
        (u.has(FileExists), "static uint64_t qq_file_exists(uint64_t p, uint64_t n) { char *r = qq_cstr(p, n); uint64_t ok = access(r, F_OK) == 0 ? 1 : 0; free(r); return ok; }\n"),
        (u.has(RemoveFile), "static uint64_t qq_remove_file(uint64_t p, uint64_t n) { char *r = qq_cstr(p, n); uint64_t rc = (uint64_t)(int64_t)unlink(r); free(r); return rc; }\n"),
        (u.has(Mkdir), "static uint64_t qq_mkdir(uint64_t p, uint64_t n) { char *r = qq_cstr(p, n); int64_t rc = 0; if (*r) { for (char *q = r + 1; *q; q++) if (*q == '/') { *q = 0; mkdir(r, 0700); *q = '/'; } } if (mkdir(r, 0700) != 0 && errno != EEXIST) rc = -1; free(r); return (uint64_t)rc; }\n"),
        (u.has(ChmodExec), super::rt_proc::C11_CHMOD_EXEC),
        (u.has(PathKind), "static uint64_t qq_path_kind(uint64_t p, uint64_t n) { char *r = qq_cstr(p, n); struct stat st; int rc = lstat(r, &st); free(r); if (rc != 0) return UINT64_MAX; return S_ISREG(st.st_mode) ? 1ULL : S_ISDIR(st.st_mode) ? 2ULL : S_ISLNK(st.st_mode) ? 3ULL : 0ULL; }\n"),
        (u.has(FsAt), super::fs_at::C11_FS_AT),
        (u.has(ReadDir), r#"static uint64_t qq_read_dir(uint64_t p, uint64_t n, uint64_t ol, uint64_t fd) {
 uint64_t len=0; if(ol) memcpy((void*)(uintptr_t)ol,&len,8);
 DIR *d=NULL;
 if(fd==UINT64_MAX){
  if(n&&memchr((const void*)(uintptr_t)p,0,(size_t)n))return 0;
  char *r=qq_cstr(p,n); d=opendir(r); free(r);
 }
#ifndef _WIN32
 else if(fd<=INT32_MAX&&n==1&&*(const char*)(uintptr_t)p=='.'){
  int h=openat((int)fd,".",O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
  if(h>=0){d=fdopendir(h);if(!d)close(h);}
 }
#endif
 if(!d) return 0;
 size_t cap=64,used=0,count=0; char *buf=malloc(cap); if(!buf) goto bad;
 for(;;) {
  errno=0; struct dirent *e=readdir(d);
  if(!e) { if(errno) goto bad; break; }
  const char *nm=e->d_name;
  if(nm[0]=='.' && (!nm[1] || (nm[1]=='.' && !nm[2]))) continue;
  size_t nl=strlen(nm);
  if(++count>1000000 || nl+2>16777216-used) goto bad;
  if(used+nl+2>cap) {
   do { cap*=2; } while(cap<used+nl+2);
   char *b=realloc(buf,cap); if(!b) goto bad;
   buf=b;
  }
  buf[used++]=e->d_type==DT_REG?1:e->d_type==DT_DIR?2:e->d_type==DT_LNK?3:0;
  memcpy(buf+used,nm,nl+1); used+=nl+1;
 }
 if(closedir(d)) { free(buf); return 0; }
 len=used; if(ol) memcpy((void*)(uintptr_t)ol,&len,8);
 return (uint64_t)(uintptr_t)buf;
bad:
 closedir(d); free(buf); return 0;
}
"#),
        (u.has(Rename), "static uint64_t qq_rename(uint64_t op, uint64_t on, uint64_t np, uint64_t nn) { char *a = qq_cstr(op, on), *b = qq_cstr(np, nn); int rc = rename(a, b); free(a); free(b); return (uint64_t)(int64_t)rc; }\n"),
        (u.has(RemoveDir), "static uint64_t qq_rmdir(uint64_t p, uint64_t n) { char *r = qq_cstr(p, n); int rc = rmdir(r); free(r); return (uint64_t)(int64_t)rc; }\n"),
        (u.has(RealPath), "static uint64_t qq_realpath(uint64_t p, uint64_t n, uint64_t ol) { char *r = qq_cstr(p, n); char *v = realpath(r, NULL); free(r); uint64_t len = v ? (uint64_t)strlen(v) : 0; if (ol) memcpy((void*)(uintptr_t)ol, &len, 8); return v ? (uint64_t)(uintptr_t)v : 0; }\n"),
        (u.has(GetPid), "static uint64_t qq_getpid(void) { return (uint64_t)(int64_t)getpid(); }\n"),
        (u.need_args(), "static int qq_argc; static char **qq_argv;\n"),
        (u.has(ArgPtr), "static inline uint64_t qq_arg_ptr(uint64_t i) { return i < (uint64_t)qq_argc ? (uint64_t)(uintptr_t)qq_argv[i] : 0; }\n"),
        (u.has(ArgLen), "static inline uint64_t qq_arg_len(uint64_t i) { return i < (uint64_t)qq_argc ? (uint64_t)strlen(qq_argv[i]) : 0; }\n"),
        (u.has(RunProc), "static uint64_t qq_run_proc(uint64_t ptrs, uint64_t lens, uint64_t argc) { if (!argc) return UINT64_MAX; if (QQ_UNLIKELY(argc >= (UINT64_MAX / sizeof(char*)) - 1)) qq_trap(0x12); char **av = (char**)malloc(((size_t)argc + 1) * sizeof(char*)); if (QQ_UNLIKELY(!av)) qq_trap(0x12); for (uint64_t i = 0; i < argc; i++) { uint64_t pi, li; memcpy(&pi, (const uint8_t*)(uintptr_t)ptrs + i * 8, 8); memcpy(&li, (const uint8_t*)(uintptr_t)lens + i * 8, 8); av[i] = qq_cstr(pi, li); } av[argc] = NULL; fflush(stdout); fflush(stderr); pid_t pid = 0; int rc = posix_spawnp(&pid, av[0], NULL, NULL, av, environ); for (uint64_t i = 0; i < argc; i++) free(av[i]); free(av); if (rc != 0) return UINT64_MAX; int st = 0; pid_t wr; do { wr = waitpid(pid, &st, 0); } while (wr < 0 && errno == EINTR); if (wr < 0) return UINT64_MAX; return WIFEXITED(st) ? (uint64_t)(int64_t)WEXITSTATUS(st) : UINT64_MAX; }\n"),
        (u.has_capture, super::rt_proc::C11_CAPTURE_PROC),
        (u.has(Getenv), "static uint64_t qq_getenv(uint64_t p, uint64_t n, uint64_t ol) { char *r = qq_cstr(p, n); const char *v = getenv(r); free(r); uint64_t len = v ? (uint64_t)strlen(v) : 0; if (ol) memcpy((void*)(uintptr_t)ol, &len, 8); return v ? (uint64_t)(uintptr_t)v : 0; }\n"),
        (u.any(&[ClockNs, TcpConnect, PollFds]), "static uint64_t qq_clock_ns(void) { struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec; }\n"),
        (u.any(&[ClockMs, UnixMs]), include_str!("clock.c")),
        (u.has(UnixMs), "static int64_t qq_unix_ms(void){int64_t t=qq_clock_ms(0);return t<0?-1:t;}\n"),
        (u.has(Exit), exit_code),
        (u.any(&[PrintStr, EprintStr]), "static inline void qq_fputs(uint64_t p, uint64_t n, FILE *f) { if (n) fwrite((const void*)(uintptr_t)p, 1, (size_t)n, f); fputc('\\n', f); fflush(f); }\n"),
        (u.has(PrintF), "static inline void qq_rt_print_f(double v) { if (v != v) printf(\"nan\\n\"); else printf(\"%.15g\\n\", v); }\n"),
    ];
    for (cond, code) in table {
        if cond { s.push_str(code); }
    }
    for (op, name, qual) in [(PreadFd, "pread", ""), (PwriteFd, "pwrite", "const ")] {
        if !u.has(op) { continue; }
        use std::fmt::Write;
        let _ = writeln!(s, "static uint64_t qq_{name}_fd(uint64_t fd, uint64_t p, uint64_t n, uint64_t off) {{ if (fd > INT32_MAX || off > INT64_MAX || n > (uint64_t)SSIZE_MAX) return UINT64_MAX; if (!n) return 0; ssize_t r; do {{ r = {name}((int)fd, ({qual}void*)(uintptr_t)p, (size_t)n, (off_t)off); }} while (r < 0 && errno == EINTR); return (uint64_t)(int64_t)r; }}");
    }
    if u.has(CloseFd) { s.push_str("static inline uint64_t qq_close_fd(uint64_t fd) { return fd > INT32_MAX ? UINT64_MAX : (uint64_t)(int64_t)close((int)fd); }\n"); }
    emit_sync_net_helpers(s, u, library); if u.has(Reactor) { super::reactor::emit(s); } emit_isa_helpers(s, u);
}
fn emit_sync_net_helpers(s: &mut String, u: &Used, library: bool) {
    use RuntimeFn::*;
    // Portable C11 serializes ordinary qq words without casting them to atomic objects.
    let at = u.rt.iter().any(|r| r.is_atomic());
    let mu = u.any(&[MutexNew, MutexFree, MutexLock, MutexUnlock, CondWait, CondWaitTimeout]);
    let signal_waits = u.has(SignalInstall) && !library;
    if u.any(&[SignalInstall, SignalTake]) { super::signal::emit_runtime_helpers(s, u, library); }
    if at || mu || u.has(HashSeed) {
        s.push_str("#ifndef QQ_SHARED\n#define QQ_SHARED static\n#endif\n");
    }
    if at {
        s.push_str(
            "#include <stdatomic.h>\n\
             QQ_SHARED atomic_uint qq_at_gate;\n\
             static inline void qq_at_enter(void){while(atomic_exchange(&qq_at_gate,1)){}}\n\
             static inline void qq_at_leave(void){atomic_store(&qq_at_gate,0);}\n\
             static inline uint64_t qq_at_take(uint64_t p){uint64_t v;qq_at_enter();memcpy(&v,(const void*)(uintptr_t)p,8);return v;}\n\
             static inline void qq_at_put(uint64_t p,uint64_t v){memcpy((void*)(uintptr_t)p,&v,8);qq_at_leave();}\n\
             #if defined(__GNUC__) || defined(__clang__)\n\
             #define QQ_AT_FAST(p,op) if(!QQ_UNLIKELY((p)&7)){op;}\n\
             #else\n\
             #define QQ_AT_FAST(p,op)\n\
             #endif\n\
             static inline uint64_t qq_at_ld(uint64_t p){QQ_AT_FAST(p,return __atomic_load_n((const uint64_t*)(uintptr_t)p,__ATOMIC_SEQ_CST))uint64_t v=qq_at_take(p);qq_at_leave();return v;}\n\
             static inline void qq_at_st(uint64_t p,uint64_t v){QQ_AT_FAST(p,__atomic_store_n((uint64_t*)(uintptr_t)p,v,__ATOMIC_SEQ_CST);return)qq_at_enter();qq_at_put(p,v);}\n\
             static inline uint64_t qq_at_add(uint64_t p,uint64_t v){QQ_AT_FAST(p,return __atomic_fetch_add((uint64_t*)(uintptr_t)p,v,__ATOMIC_SEQ_CST))uint64_t old=qq_at_take(p);qq_at_put(p,old+v);return old;}\n\
             static inline uint64_t qq_at_sub(uint64_t p,uint64_t v){return qq_at_add(p,0-v);}\n\
             static inline uint64_t qq_at_xchg(uint64_t p,uint64_t v){QQ_AT_FAST(p,return __atomic_exchange_n((uint64_t*)(uintptr_t)p,v,__ATOMIC_SEQ_CST))uint64_t old=qq_at_take(p);qq_at_put(p,v);return old;}\n\
             static inline uint64_t qq_cas(uint64_t p,uint64_t e,uint64_t d){QQ_AT_FAST(p,__atomic_compare_exchange_n((uint64_t*)(uintptr_t)p,&e,d,0,__ATOMIC_SEQ_CST,__ATOMIC_SEQ_CST);return e)uint64_t old=qq_at_take(p);if(old==e)qq_at_put(p,d);else qq_at_leave();return old;}\n\
             #undef QQ_AT_FAST\n",
        );
    }
    if mu {
        s.push_str(
            "#include <stdatomic.h>\n\
             typedef struct{pthread_mutex_t m;_Atomic uint64_t owner;unsigned sleepers;}qq_mu;\n\
             QQ_SHARED _Thread_local uint8_t qq_tid_key;\n\
             static inline uint64_t qq_tid(void){return(uint64_t)(uintptr_t)&qq_tid_key;}\n\
             static inline uint64_t qq_mu_ld(qq_mu *p){return atomic_load_explicit(&p->owner,memory_order_acquire);}\n\
             static inline void qq_mu_st(qq_mu *p,uint64_t v){atomic_store_explicit(&p->owner,v,memory_order_release);}\n\
             static inline int qq_mu_release(qq_mu *p){qq_mu_st(p,0);return pthread_mutex_unlock(&p->m)==0;}\n",
        ); if u.has(CondWait) { s.push_str("static inline void qq_cwait(uint64_t c,uint64_t m){if(!c||!m)return;qq_mu *p=(qq_mu*)(uintptr_t)m;uint64_t me=qq_tid();if(qq_mu_ld(p)!=me)return;p->sleepers++;qq_mu_st(p,0);pthread_cond_wait((pthread_cond_t*)(uintptr_t)c,&p->m);qq_mu_st(p,me);p->sleepers--;}\n"); }
    }
    let table = [
        (u.has(ThreadSpawn), "typedef struct { uint64_t fn, arg; } qq_ta;\nstatic void *qq_tramp(void *p) { qq_ta a = *(qq_ta*)p; free(p); ((void(*)(uint64_t))(uintptr_t)a.fn)(a.arg); return NULL; }\nstatic uint64_t qq_tspawn(uint64_t fn, uint64_t arg) { if (!fn) return 0; qq_ta *b = (qq_ta*)malloc(sizeof(qq_ta)); if (!b) return 0; b->fn = fn; b->arg = arg; pthread_t t; if (pthread_create(&t, NULL, qq_tramp, b) != 0) { free(b); return 0; } return (uint64_t)(uintptr_t)t; }\n"),
        (u.has(ThreadJoin), "static uint64_t qq_tjoin(uint64_t h) { return h && pthread_join((pthread_t)(uintptr_t)h, NULL) == 0 ? 0ULL : UINT64_MAX; }\n"),
        (u.has(SleepNs), "static void qq_sleep_ns(uint64_t ns) { struct timespec ts = { (time_t)(ns / 1000000000ULL), (long)(ns % 1000000000ULL) }; while (nanosleep(&ts, &ts) < 0 && errno == EINTR) { /* retry */ } }\n"),
        (u.has(CpuCount), "static uint64_t qq_cpu_count(void) { long n = sysconf(_SC_NPROCESSORS_ONLN); return n > 0 ? (uint64_t)n : 1ULL; }\n"),
        (u.has(MutexNew), "static uint64_t qq_mnew(void){qq_mu *m=(qq_mu*)malloc(sizeof(*m));if(QQ_UNLIKELY(!m))qq_trap(0x12);if(QQ_UNLIKELY(pthread_mutex_init(&m->m,NULL)!=0)){free(m);qq_trap(0x12);}atomic_init(&m->owner,0);m->sleepers=0;return(uint64_t)(uintptr_t)m;}\n"),
        (u.has(MutexFree), "static void qq_mfree(uint64_t m){if(!m)return;qq_mu *p=(qq_mu*)(uintptr_t)m;uint64_t o=qq_mu_ld(p);if(o?o!=qq_tid():pthread_mutex_trylock(&p->m)!=0)return;unsigned busy=p->sleepers;if(qq_mu_release(p)&&!busy&&pthread_mutex_destroy(&p->m)==0)free(p);}\n"),
        (u.has(MutexLock), "static inline void qq_mlock(uint64_t m){if(!m)return;qq_mu *p=(qq_mu*)(uintptr_t)m;if(!pthread_mutex_lock(&p->m))qq_mu_st(p,qq_tid());}\n"),
        (u.has(MutexUnlock), "static inline void qq_munlock(uint64_t m){if(!m)return;qq_mu *p=(qq_mu*)(uintptr_t)m;if(qq_mu_ld(p)==qq_tid())qq_mu_release(p);}\n"),
        (u.has(CondNew), "static uint64_t qq_cnew(void) { pthread_cond_t *c = (pthread_cond_t*)malloc(sizeof(*c)); int ok; if (QQ_UNLIKELY(!c)) qq_trap(0x12);\n#if defined(__APPLE__)\nok=pthread_cond_init(c,NULL);\n#else\npthread_condattr_t a;ok=pthread_condattr_init(&a);if(!ok){ok=pthread_condattr_setclock(&a,CLOCK_MONOTONIC);if(!ok)ok=pthread_cond_init(c,&a);pthread_condattr_destroy(&a);}\n#endif\nif (QQ_UNLIKELY(ok)) { free(c); qq_trap(0x12); } return (uint64_t)(uintptr_t)c; }\n"),
        (u.has(CondFree), "static void qq_cfree(uint64_t c) { if (!c) return; pthread_cond_t *p = (pthread_cond_t*)(uintptr_t)c; if (!pthread_cond_destroy(p)) free(p); }\n"),
        (u.has(CondWaitTimeout), "static inline uint64_t qq_cwait_timeout(uint64_t c,uint64_t m,uint64_t ms){if(!c||!m)return 0;qq_mu *p=(qq_mu*)(uintptr_t)m;uint64_t me=qq_tid();if(qq_mu_ld(p)!=me)return 0;struct timespec ts;uint64_t add_s=ms/1000ULL;uint64_t add_ns=(ms%1000ULL)*1000000ULL;int rc;\n#if defined(__APPLE__)\nif(add_s>0x7fffffffULL){ts.tv_sec=(time_t)0x7fffffff;ts.tv_nsec=999999999L;}else{ts.tv_sec=(time_t)add_s;ts.tv_nsec=(long)add_ns;}\np->sleepers++;qq_mu_st(p,0);rc=pthread_cond_timedwait_relative_np((pthread_cond_t*)(uintptr_t)c,&p->m,&ts);\n#else\nuint64_t max_sec=sizeof(time_t)>=8?0x7fffffffffffffffULL:0x7fffffffULL;if(clock_gettime(CLOCK_MONOTONIC,&ts)!=0)qq_trap(0x12);if((uint64_t)ts.tv_sec>=max_sec||add_s>max_sec-(uint64_t)ts.tv_sec||(add_s==max_sec-(uint64_t)ts.tv_sec&&(uint64_t)ts.tv_nsec+add_ns>=1000000000ULL)){ts.tv_sec=(time_t)max_sec;ts.tv_nsec=999999999L;}else{ts.tv_sec+=(time_t)add_s;ts.tv_nsec+=(long)add_ns;if(ts.tv_nsec>=1000000000L){ts.tv_sec++;ts.tv_nsec-=1000000000L;}}\np->sleepers++;qq_mu_st(p,0);rc=pthread_cond_timedwait((pthread_cond_t*)(uintptr_t)c,&p->m,&ts);\n#endif\nqq_mu_st(p,me);p->sleepers--;if(rc==0)return 1;if(rc==ETIMEDOUT)return 0;qq_trap(0x12);return 0;}\n"),
        (u.has(CondSignal), "static inline void qq_csig(uint64_t c) { if (c) pthread_cond_signal((pthread_cond_t*)(uintptr_t)c); }\n"),
        (u.has(CondBroadcast), "static inline void qq_cbcast(uint64_t c) { if (c) pthread_cond_broadcast((pthread_cond_t*)(uintptr_t)c); }\n"),
        (u.any(&[TcpAccept, TcpConnect]), "static void qq_nosigpipe(int fd) {\n int one = 1; (void)one; (void)fd;\n#ifdef SO_NOSIGPIPE\n setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));\n#endif\n#ifdef TCP_NODELAY\n setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));\n#endif\n}\n"),
        (u.any(&[TcpListen, TcpAccept, TcpConnect]), "static int qq_sock_cloexec(void) {\n#ifdef SOCK_CLOEXEC\n return socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);\n#else\n int fd = socket(AF_INET, SOCK_STREAM, 0);\n if (fd >= 0 && fcntl(fd, F_SETFD, FD_CLOEXEC) != 0) { close(fd); return -1; }\n return fd;\n#endif\n}\n"),
        (u.has(TcpListen), "static uint64_t qq_tcp_listen(uint64_t hp, uint64_t hl, uint64_t port) { if (port > 65535ULL) return UINT64_MAX; int fd = qq_sock_cloexec(); if (fd < 0) return UINT64_MAX; int one = 1; setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)); struct sockaddr_in sa; memset(&sa, 0, sizeof(sa)); sa.sin_family = AF_INET; sa.sin_port = htons((uint16_t)port); if (hl == 0) { sa.sin_addr.s_addr = htonl(INADDR_ANY); } else { char *h = qq_cstr(hp, hl); int ok = inet_pton(AF_INET, h, &sa.sin_addr); free(h); if (ok != 1) { close(fd); return UINT64_MAX; } } if (bind(fd, (struct sockaddr*)&sa, sizeof(sa)) < 0 || listen(fd, SOMAXCONN) < 0) { close(fd); return UINT64_MAX; } return (uint64_t)(int64_t)fd; }\n"),
        (u.has(TcpLocalPort), "static uint64_t qq_tcp_port(uint64_t fd) { if (fd > INT32_MAX) return UINT64_MAX; struct sockaddr_in sa; socklen_t sl = sizeof(sa); if (getsockname((int)fd, (struct sockaddr*)&sa, &sl) < 0) return UINT64_MAX; return (uint64_t)ntohs(sa.sin_port); }\n"),
        (u.has(TcpAccept) && !signal_waits, "static uint64_t qq_tcp_accept(uint64_t fd) { if (fd > INT32_MAX) return UINT64_MAX; int c;\n#if defined(__linux__) || defined(__FreeBSD__)\n do { c = accept4((int)fd, NULL, NULL, SOCK_CLOEXEC); } while (c < 0 && errno == EINTR);\n#else\n do { c = accept((int)fd, NULL, NULL); } while (c < 0 && errno == EINTR);\n if (c >= 0 && fcntl(c, F_SETFD, FD_CLOEXEC) != 0) { close(c); return UINT64_MAX; }\n#endif\n if (c >= 0) qq_nosigpipe(c); return (uint64_t)(int64_t)c; }\n"),
        (u.any(&[TcpConnect, PollFds]), "static int qq_wait_ms(struct pollfd *p, nfds_t n, int ms, uint64_t end) {
 for(;;){
  if(ms>0){
   uint64_t now=qq_clock_ns();
   if(!end) end=now+(uint64_t)ms*1000000;
   else if(now>=end) return 0;
   else ms=(int)((end-now+999999)/1000000);
  }
  int rc=poll(p,n,ms);
  if(rc>=0 || errno!=EINTR) return rc;
  if(!ms) return 0;
 }
}
"),
        (u.has(TcpConnect), "static int qq_connect_ms(int fd, struct sockaddr_in *sa, int ms) {
 if(!ms) return connect(fd,(struct sockaddr*)sa,sizeof(*sa));
 uint64_t end=qq_clock_ns()+(uint64_t)ms*1000000;
 int flags=fcntl(fd,F_GETFL,0);
 if(flags<0 || fcntl(fd,F_SETFL,flags|O_NONBLOCK)<0) return -1;
 if(connect(fd,(struct sockaddr*)sa,sizeof(*sa))<0){
  if(errno!=EINPROGRESS && errno!=EINTR) return -1;
  struct pollfd p={fd,POLLOUT,0};
  int rc=qq_wait_ms(&p,1,ms,end);
  if(!rc){errno=ETIMEDOUT;return -1;}
  if(rc<0 || !(p.revents&POLLOUT)) return -1;
  int e=0; socklen_t n=sizeof(e);
  if(getsockopt(fd,SOL_SOCKET,SO_ERROR,&e,&n)<0 || n!=sizeof(e)) return -1;
  if(e){errno=e;return -1;}
 }
 return fcntl(fd,F_SETFL,flags);
}
"),
        (u.has(TcpConnect), "static uint64_t qq_tcp_conn(uint64_t hp, uint64_t hl, uint64_t port, uint64_t first, uint64_t ms) { if (port > 65535ULL || ms > 2147483647ULL) return UINT64_MAX; char *h = qq_cstr(hp, hl); struct sockaddr_in sa; memset(&sa, 0, sizeof(sa)); sa.sin_family = AF_INET; sa.sin_port = htons((uint16_t)port); if (inet_pton(AF_INET, h, &sa.sin_addr) != 1) { struct addrinfo hints, *res = NULL; memset(&hints, 0, sizeof(hints)); hints.ai_family = AF_INET; hints.ai_socktype = SOCK_STREAM; if (getaddrinfo(h, NULL, &hints, &res) != 0 || !res || !res->ai_addr || res->ai_addrlen < sizeof(sa)) { if (res) freeaddrinfo(res); free(h); return UINT64_MAX; } memcpy(&sa, res->ai_addr, sizeof(sa)); sa.sin_port = htons((uint16_t)port); freeaddrinfo(res); } free(h); int fd = qq_sock_cloexec(); if (fd < 0) return UINT64_MAX; int rc;\n#if defined(__APPLE__) && defined(CONNECT_RESUME_ON_READ_WRITE)\n if (first) { sa_endpoints_t ep = {.sae_dstaddr=(struct sockaddr*)&sa, .sae_dstaddrlen=sizeof(sa)}; rc=connectx(fd,&ep,SAE_ASSOCID_ANY,CONNECT_RESUME_ON_READ_WRITE,NULL,0,NULL,NULL); } else\n#else\n (void)first;\n#endif\n rc=qq_connect_ms(fd,&sa,(int)ms); if (rc < 0) { close(fd); return UINT64_MAX; } qq_nosigpipe(fd); return (uint64_t)(int64_t)fd; }\n"),
        (u.has(FdSetNonblock), "#ifdef __APPLE__\n#include <sys/ioctl.h>\n#endif\nstatic uint64_t qq_set_nb(uint64_t fd, uint64_t nb) { if (fd > INT32_MAX) return UINT64_MAX;\n#ifdef __APPLE__\n int on = nb != 0; if (ioctl((int)fd, FIONBIO, &on) == 0) return 0;\n#endif\n int fl = fcntl((int)fd, F_GETFL, 0); if (fl < 0) return UINT64_MAX; return fcntl((int)fd, F_SETFL, nb ? (fl | O_NONBLOCK) : (fl & ~O_NONBLOCK)) < 0 ? UINT64_MAX : 0ULL; }\n"),
        // A library can unload while its host still owns live threads.
        (u.has(PollFds), if library { "static int qq_poll_fd(uint64_t fd) { return (fd >> 63) ? -1 : (fd > INT32_MAX ? INT32_MAX : (int)fd); }\nstatic struct pollfd *qq_poll_reserve(size_t n, void **tmp) { return *tmp = malloc(n * sizeof(struct pollfd)); }\n" } else { include_str!("poll.c") }),
        (u.has(PollFds) && !signal_waits, "static uint64_t qq_poll(uint64_t fp, uint64_t ep, uint64_t rp, uint64_t n, uint64_t to) { if (n > 268435456ULL || n > ~(size_t)0 / sizeof(struct pollfd)) return UINT64_MAX; void *tmp = NULL; struct pollfd small[32], *pf = n <= 32 ? small : qq_poll_reserve((size_t)n, &tmp); if (!pf) return UINT64_MAX; for (uint64_t i = 0; i < n; i++) { uint64_t fd, ev; memcpy(&fd, (const uint8_t*)(uintptr_t)fp + i * 8, 8); memcpy(&ev, (const uint8_t*)(uintptr_t)ep + i * 8, 8); pf[i].fd = qq_poll_fd(fd); pf[i].events = (short)((ev & 1 ? POLLIN : 0) | (ev & 2 ? POLLOUT : 0)); pf[i].revents = 0; } int64_t ti = (int64_t)to; int t = ti < 0 ? -1 : ti > 2147483647LL ? 2147483647 : (int)ti; int rc = qq_wait_ms(pf, (nfds_t)n, t, 0); if (rc >= 0) { for (uint64_t i = 0; i < n; i++) { short rv = rc ? pf[i].revents : 0; uint64_t out = (rv & POLLIN ? 1ULL : 0) | (rv & POLLOUT ? 2ULL : 0) | (rv & (POLLERR | POLLNVAL) ? 4ULL : 0) | (rv & POLLHUP ? 8ULL : 0); memcpy((uint8_t*)(uintptr_t)rp + i * 8, &out, 8); } } if (tmp) free(tmp); return (uint64_t)(int64_t)rc; }\n"),
    ];
    for (cond, code) in table {
        if cond { s.push_str(code); }
    }
    if signal_waits && u.has(TcpAccept) { super::signal::emit_accept_helper(s); }
    if signal_waits && u.has(PollFds) { super::signal::emit_poll_helper(s); }
}

fn emit_crc32_helper(s: &mut String, u: &Used) {
    use RuntimeFn::*;
    use std::fmt::Write;
    let (u8_, u32_, u64_) = (u.has(Crc32U8), u.has(Crc32U32), u.has(Crc32U64));
    let rows = if u64_ { 8 } else if u32_ { 4 } else { 1 };
    s.push_str("#if defined(__ARM_FEATURE_CRC32)\n");
    if u8_ { s.push_str("static inline uint64_t qq_crc32_u8(uint64_t c,uint64_t b){return (uint64_t)__builtin_arm_crc32b((uint32_t)c,(uint8_t)b);}\n"); }
    if u32_ { s.push_str("static inline uint64_t qq_crc32_u32(uint64_t c,uint64_t v){return (uint64_t)__builtin_arm_crc32w((uint32_t)c,(uint32_t)v);}\n"); }
    if u64_ { s.push_str("static inline uint64_t qq_crc32_u64(uint64_t c,uint64_t v){return (uint64_t)__builtin_arm_crc32d((uint32_t)c,v);}\n"); }
    let _ = writeln!(s, "#else\nstatic const uint32_t _qq_ct[{rows}][256]={{");
    let mut t0 = [0u32; 256];
    for (i, slot) in t0.iter_mut().enumerate() {
        let mut c = i as u32;
        for _ in 0..8 { c = if (c & 1) != 0 { (c >> 1) ^ 0xedb8_8320 } else { c >> 1 }; }
        *slot = c;
    }
    let mut prev = t0;
    for k in 0..rows {
        if k > 0 {
            for slot in &mut prev { *slot = (*slot >> 8) ^ t0[(*slot & 0xff) as usize]; }
            s.push_str(",\n");
        }
        s.push('{');
        for (i, &val) in prev.iter().enumerate() {
            if i > 0 { s.push_str(if (i & 15) == 0 { ",\n" } else { "," }); }
            let _ = write!(s, "{val}U");
        }
        s.push('}');
    }
    s.push_str("\n};\n");
    if u8_ { s.push_str("static inline uint64_t qq_crc32_u8(uint64_t c,uint64_t b){uint32_t x=(uint32_t)c;return (uint64_t)((x>>8)^_qq_ct[0][(uint8_t)(x^b)]);}\n"); }
    if u32_ { s.push_str("static inline uint64_t qq_crc32_u32(uint64_t c,uint64_t v){uint32_t x=(uint32_t)c^(uint32_t)v;return (uint64_t)((_qq_ct[3][(uint8_t)x]^_qq_ct[2][(uint8_t)(x>>8)])^(_qq_ct[1][(uint8_t)(x>>16)]^_qq_ct[0][x>>24]));}\n"); }
    if u64_ { s.push_str("static inline uint64_t qq_crc32_u64(uint64_t c,uint64_t v){v^=(uint64_t)(uint32_t)c;return (uint64_t)(((_qq_ct[7][(uint8_t)v]^_qq_ct[6][(uint8_t)(v>>8)])^(_qq_ct[5][(uint8_t)(v>>16)]^_qq_ct[4][(uint8_t)(v>>24)]))^((_qq_ct[3][(uint8_t)(v>>32)]^_qq_ct[2][(uint8_t)(v>>40)])^(_qq_ct[1][(uint8_t)(v>>48)]^_qq_ct[0][v>>56])));}\n"); }
    s.push_str("#endif\n");
}

fn emit_isa_helpers(s: &mut String, u: &Used) {
    use RuntimeFn::*;
    if u.any(&[Crc32U8, Crc32U32, Crc32U64]) { emit_crc32_helper(s, u); }
    if u.has_crc32_str { super::crc32::emit_pclmul_helper(s); }
    if u.any(&[Popcnt, Clz, Ctz, Bswap32, Bswap64]) {
        s.push_str(
            "#if defined(__GNUC__) || defined(__clang__)\n\
             static inline uint64_t qq_popcnt(uint64_t x){return (uint64_t)__builtin_popcountll(x);}\n\
             static inline uint64_t qq_clz(uint64_t x){return x?(uint64_t)__builtin_clzll(x):64ULL;}\n\
             static inline uint64_t qq_ctz(uint64_t x){return x?(uint64_t)__builtin_ctzll(x):64ULL;}\n\
             static inline uint64_t qq_bswap32(uint64_t x){return (uint64_t)__builtin_bswap32((uint32_t)x);}\n\
             static inline uint64_t qq_bswap64(uint64_t x){return (uint64_t)__builtin_bswap64(x);}\n\
             #else\n\
             static inline uint64_t qq_popcnt(uint64_t x){uint64_t c=0;while(x){x&=x-1;c++;}return c;}\n\
             static inline uint64_t qq_clz(uint64_t x){if(!x)return 64ULL;uint64_t c=0;for(int i=63;i>=0&&!((x>>i)&1ULL);i--)c++;return c;}\n\
             static inline uint64_t qq_ctz(uint64_t x){if(!x)return 64ULL;uint64_t c=0;while(!(x&1ULL)){x>>=1;c++;}return c;}\n\
             static inline uint64_t qq_bswap64(uint64_t x){uint64_t r=0;for(int i=0;i<8;i++){r=(r<<8)|(x&0xffULL);x>>=8;}return r;}\n\
             static inline uint64_t qq_bswap32(uint64_t x){return qq_bswap64(x)>>32;}\n\
             #endif\n",
        );
    }
    if u.has(Umulh) {
        s.push_str("#if defined(__SIZEOF_INT128__)\nstatic inline uint64_t qq_umulh(uint64_t a,uint64_t b){return (uint64_t)(((__uint128_t)a*b)>>64);}\n#else\nstatic inline uint64_t qq_umulh(uint64_t a,uint64_t b){uint64_t al=a&0xffffffffULL,ah=a>>32,bl=b&0xffffffffULL,bh=b>>32,ll=al*bl,lh=al*bh,hl=ah*bl,mid=(ll>>32)+(lh&0xffffffffULL)+(hl&0xffffffffULL);return ah*bh+(lh>>32)+(hl>>32)+(mid>>32);}\n#endif\n");
    }
    if u.has(SysRandom) {
        s.push_str("static uint64_t qq_sys_random(uint64_t p,uint64_t n){uint8_t *b=(uint8_t*)(uintptr_t)p;while(n){size_t k=n>256ULL?256:(size_t)n;if(getentropy(b,k)!=0)return UINT64_MAX;b+=k;n-=k;}return 0ULL;}\n");
    }
    if u.has(HashSeed) { emit_hash_seed_helper(s); }
    if u.has(AsmU32) {
        s.push_str("#error \"asm_u32 is unavailable in C11 output\"\nstatic inline void qq_asm_u32(uint64_t w){(void)w;}\n");
    }
    if u.has(Sha256Block) { emit_sha256_helper(s); }
}

fn emit_sha256_helper(s: &mut String) {
    use std::fmt::Write;
    s.push_str("static const uint32_t _qq_sk[64]={");
    for (i, &k) in crate::sha256::K.iter().enumerate() {
        if i > 0 { s.push(','); }
        let _ = write!(s, "0x{k:08x}U");
    }
    s.push_str(
        "};\n#if defined(__ARM_FEATURE_SHA2)\n\
         static void qq_sha256_block(uint64_t sp,uint64_t bp){\
         uint32_t sa[8],sb[16];memcpy(sa,(const void*)(uintptr_t)sp,32);memcpy(sb,(const void*)(uintptr_t)bp,64);\
         uint32x4_t s0=vld1q_u32(sa),s1=vld1q_u32(sa+4),a0=s0,a1=s1,\
         m0=vreinterpretq_u32_u8(vrev32q_u8(vreinterpretq_u8_u32(vld1q_u32(sb)))),\
         m1=vreinterpretq_u32_u8(vrev32q_u8(vreinterpretq_u8_u32(vld1q_u32(sb+4)))),\
         m2=vreinterpretq_u32_u8(vrev32q_u8(vreinterpretq_u8_u32(vld1q_u32(sb+8)))),\
         m3=vreinterpretq_u32_u8(vrev32q_u8(vreinterpretq_u8_u32(vld1q_u32(sb+12))));\
         for(int r=0;r<4;r++){const uint32_t *k=_qq_sk+r*16;\
         uint32x4_t t,t0=vaddq_u32(m0,vld1q_u32(k)),t1=vaddq_u32(m1,vld1q_u32(k+4)),t2=vaddq_u32(m2,vld1q_u32(k+8)),t3=vaddq_u32(m3,vld1q_u32(k+12));\
         t=s0;s0=vsha256hq_u32(s0,s1,t0);s1=vsha256h2q_u32(s1,t,t0);if(r<3)m0=vsha256su1q_u32(vsha256su0q_u32(m0,m1),m2,m3);\
         t=s0;s0=vsha256hq_u32(s0,s1,t1);s1=vsha256h2q_u32(s1,t,t1);if(r<3)m1=vsha256su1q_u32(vsha256su0q_u32(m1,m2),m3,m0);\
         t=s0;s0=vsha256hq_u32(s0,s1,t2);s1=vsha256h2q_u32(s1,t,t2);if(r<3)m2=vsha256su1q_u32(vsha256su0q_u32(m2,m3),m0,m1);\
         t=s0;s0=vsha256hq_u32(s0,s1,t3);s1=vsha256h2q_u32(s1,t,t3);if(r<3)m3=vsha256su1q_u32(vsha256su0q_u32(m3,m0),m1,m2);}\
         vst1q_u32(sa,vaddq_u32(s0,a0));vst1q_u32(sa+4,vaddq_u32(s1,a1));memcpy((void*)(uintptr_t)sp,sa,32);}\n\
         #else\n\
         static void _qq_sha256_sw(void *sp,const void *bp){\
         uint32_t h[8],w[64];uint8_t b[64];memcpy(h,sp,32);memcpy(b,bp,64);\
         for(int i=0;i<16;i++)w[i]=((uint32_t)b[i*4]<<24)|((uint32_t)b[i*4+1]<<16)|((uint32_t)b[i*4+2]<<8)|b[i*4+3];\n\
         #define Q_R(x,n) (((x)>>(n))|((x)<<(32-(n))))\n\
         for(int i=16;i<64;i++){uint32_t s0=Q_R(w[i-15],7)^Q_R(w[i-15],18)^(w[i-15]>>3),s1=Q_R(w[i-2],17)^Q_R(w[i-2],19)^(w[i-2]>>10);w[i]=w[i-16]+s0+w[i-7]+s1;}\
         uint32_t a=h[0],bb=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];\
         for(int i=0;i<64;i++){uint32_t s1=Q_R(e,6)^Q_R(e,11)^Q_R(e,25),t1=hh+s1+((e&f)^((~e)&g))+_qq_sk[i]+w[i],\
         s0=Q_R(a,2)^Q_R(a,13)^Q_R(a,22),t2=s0+((a&bb)^(a&c)^(bb&c));hh=g;g=f;f=e;e=d+t1;d=c;c=bb;bb=a;a=t1+t2;}\n\
         #undef Q_R\n\
         h[0]+=a;h[1]+=bb;h[2]+=c;h[3]+=d;h[4]+=e;h[5]+=f;h[6]+=g;h[7]+=hh;memcpy(sp,h,32);}\n\
         #ifdef QQ_X64_SHANI\n\
         static int _qq_shani_st=0;\n\
         QQ_COLD static int _qq_shani_probe(void){uint32_t a,b,c,d;int ok=1;\
         __asm__(\"cpuid\":\"=a\"(a),\"=b\"(b),\"=c\"(c),\"=d\"(d):\"a\"(0),\"c\"(0));\
         if(a>=7){__asm__(\"cpuid\":\"=a\"(a),\"=b\"(b),\"=c\"(c),\"=d\"(d):\"a\"(1),\"c\"(0));\
         if((c&0x00080200U)==0x00080200U){__asm__(\"cpuid\":\"=a\"(a),\"=b\"(b),\"=c\"(c),\"=d\"(d):\"a\"(7),\"c\"(0));if(b&0x20000000U)ok=2;}}\
         __atomic_store_n(&_qq_shani_st,ok,__ATOMIC_RELAXED);return ok;}\n\
         __attribute__((target(\"sha,sse4.1,ssse3\"))) static void _qq_sha256_ni(void *sp,const void *bp){\
         const __m128i shuf=_mm_set_epi64x(0x0c0d0e0f08090a0bULL,0x0405060700010203ULL);\
         __m128i t0=_mm_loadu_si128((const __m128i*)sp),t1=_mm_loadu_si128((const __m128i*)((const uint8_t*)sp+16));\
         __m128i tmp=_mm_shuffle_epi32(t0,0xB1),s1=_mm_shuffle_epi32(t1,0x1B),s0=_mm_alignr_epi8(tmp,s1,8);s1=_mm_blend_epi16(s1,tmp,0xF0);\
         __m128i a0=s0,a1=s1;const uint8_t *b=(const uint8_t*)bp;\
         __m128i m0=_mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)b),shuf),m1=_mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(b+16)),shuf),\
         m2=_mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(b+32)),shuf),m3=_mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(b+48)),shuf),msg;\n\
         #define Q_SN(M0,M1,M2,M3,K,U) do{msg=_mm_add_epi32(M0,_mm_loadu_si128((const __m128i*)(_qq_sk+(K))));s1=_mm_sha256rnds2_epu32(s1,s0,msg);if(U){tmp=_mm_alignr_epi8(M3,M2,4);M0=_mm_sha256msg1_epu32(M0,M1);}msg=_mm_shuffle_epi32(msg,0x0E);s0=_mm_sha256rnds2_epu32(s0,s1,msg);if(U){M0=_mm_add_epi32(M0,tmp);M0=_mm_sha256msg2_epu32(M0,M3);}}while(0)\n\
         Q_SN(m0,m1,m2,m3,0,1);Q_SN(m1,m2,m3,m0,4,1);Q_SN(m2,m3,m0,m1,8,1);Q_SN(m3,m0,m1,m2,12,1);\
         Q_SN(m0,m1,m2,m3,16,1);Q_SN(m1,m2,m3,m0,20,1);Q_SN(m2,m3,m0,m1,24,1);Q_SN(m3,m0,m1,m2,28,1);\
         Q_SN(m0,m1,m2,m3,32,1);Q_SN(m1,m2,m3,m0,36,1);Q_SN(m2,m3,m0,m1,40,1);Q_SN(m3,m0,m1,m2,44,1);\
         Q_SN(m0,m1,m2,m3,48,0);Q_SN(m1,m2,m3,m0,52,0);Q_SN(m2,m3,m0,m1,56,0);Q_SN(m3,m0,m1,m2,60,0);\n\
         #undef Q_SN\n\
         s0=_mm_add_epi32(s0,a0);s1=_mm_add_epi32(s1,a1);tmp=_mm_shuffle_epi32(s0,0x1B);s1=_mm_shuffle_epi32(s1,0xB1);\
         _mm_storeu_si128((__m128i*)sp,_mm_blend_epi16(tmp,s1,0xF0));_mm_storeu_si128((__m128i*)((uint8_t*)sp+16),_mm_alignr_epi8(s1,tmp,8));}\n\
         static inline void qq_sha256_block(uint64_t sp,uint64_t bp){int s=__atomic_load_n(&_qq_shani_st,__ATOMIC_RELAXED);if(QQ_UNLIKELY(!s))s=_qq_shani_probe();if(QQ_UNLIKELY(s!=2))_qq_sha256_sw((void*)(uintptr_t)sp,(const void*)(uintptr_t)bp);else _qq_sha256_ni((void*)(uintptr_t)sp,(const void*)(uintptr_t)bp);}\n\
         #else\n\
         static inline void qq_sha256_block(uint64_t sp,uint64_t bp){_qq_sha256_sw((void*)(uintptr_t)sp,(const void*)(uintptr_t)bp);}\n\
         #endif\n\
         #endif\n",
    );
}

fn emit_hash_seed_helper(s: &mut String) {
    s.push_str(
        "#include <stdatomic.h>\nQQ_SHARED _Atomic uint64_t _qq_hs_st,_qq_hs_c;\nQQ_SHARED uint64_t _qq_hs_k0,_qq_hs_k1;\n\
         #ifdef _WIN32\n\
         extern __declspec(dllimport) void *__stdcall LoadLibraryA(const char*);\n\
         extern __declspec(dllimport) void *__stdcall GetProcAddress(void*,const char*);\n\
         static int _qq_os_seed16(uint64_t k[2]){void *h=LoadLibraryA(\"bcrypt.dll\");if(!h)return -1;typedef long(__stdcall *fn)(void*,unsigned char*,unsigned long,unsigned long);fn f=(fn)GetProcAddress(h,\"BCryptGenRandom\");return f&&f(NULL,(unsigned char*)k,16,2)==0?0:-1;}\n\
         #else\n\
         static int _qq_os_seed16(uint64_t k[2]){return getentropy(k,16)==0?0:-1;}\n\
         #endif\n\
         #define _QQ_HS_LD(p) atomic_load_explicit((p),memory_order_acquire)\n\
         #define _QQ_HS_ST(p,v) atomic_store_explicit((p),(v),memory_order_release)\n\
         #define _QQ_HS_CAS(p,e,d) atomic_compare_exchange_strong_explicit((p),(e),(d),memory_order_acq_rel,memory_order_acquire)\n\
         #define _QQ_HS_ADD(p) (atomic_fetch_add_explicit((p),1ULL,memory_order_relaxed)+1ULL)\n\
         #define _QQ_SR(v0,v1,v2,v3) do{v0+=v1;v1=(v1<<13)|(v1>>51);v1^=v0;v0=(v0<<32)|(v0>>32);v2+=v3;v3=(v3<<16)|(v3>>48);v3^=v2;v0+=v3;v3=(v3<<21)|(v3>>43);v3^=v0;v2+=v1;v1=(v1<<17)|(v1>>47);v1^=v2;v2=(v2<<32)|(v2>>32);}while(0)\n\
         static uint64_t qq_hash_seed(void){\n\
          if(QQ_UNLIKELY(_QQ_HS_LD(&_qq_hs_st)!=2ULL)){\n\
           uint64_t exp=0ULL;\n\
           if(_QQ_HS_CAS(&_qq_hs_st,&exp,1ULL)){uint64_t k[2]={0,0};if(_qq_os_seed16(k)!=0)qq_trap(0x22);_qq_hs_k0=k[0];_qq_hs_k1=k[1];_QQ_HS_ST(&_qq_hs_st,2ULL);}\n\
           else{while(_QQ_HS_LD(&_qq_hs_st)!=2ULL){}}\n\
          }\n\
          uint64_t c=_QQ_HS_ADD(&_qq_hs_c);\n\
          uint64_t v0=_qq_hs_k0^0x736f6d6570736575ULL,v1=_qq_hs_k1^0x646f72616e646f6dULL,v2=_qq_hs_k0^0x6c7967656e657261ULL,v3=_qq_hs_k1^0x7465646279746573ULL^c;\n\
          _QQ_SR(v0,v1,v2,v3);v0^=c;uint64_t b=0x0800000000000000ULL;v3^=b;_QQ_SR(v0,v1,v2,v3);v0^=b;v2^=0xffULL;\n\
          _QQ_SR(v0,v1,v2,v3);_QQ_SR(v0,v1,v2,v3);_QQ_SR(v0,v1,v2,v3);\n\
          uint64_t r=v0^v1^v2^v3;return r?r:1ULL;\n\
         }\n\
         #undef _QQ_SR\n#undef _QQ_HS_LD\n#undef _QQ_HS_ST\n#undef _QQ_HS_CAS\n#undef _QQ_HS_ADD\n",
    );
}
