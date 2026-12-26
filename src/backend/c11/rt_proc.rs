use crate::check::{Checked, FnSig};
use crate::mir::{MirFn, MirProgram};
use crate::types::Ty;

/// Recognizes `std/os._capture_proc(ptrs, lens *uint, n, max_bytes uint, out *[5]uint) int`.
pub(crate) fn is_std_os_capture_sig(c: &Checked, sig: &FnSig) -> bool {
    let m = &c.program.modules[sig.module];
    if !m.is_std || sig.name != "_capture_proc" || sig.recv.is_some() || sig.recv_enum.is_some() || sig.fallible || sig.params.len() != 5 {
        return false;
    }
    if m.name != "os" && m.name != "std_os" && !m.name.starts_with("std_os_") {
        return false;
    }
    if sig.ret != c.types.i64_ || sig.params[2].1 != c.types.u64_ || sig.params[3].1 != c.types.u64_ {
        return false;
    }
    let is_mut_u64 = |ty| matches!(*c.types.get(ty), Ty::Ptr { is_const: false, inner } if inner == c.types.u64_);
    if !is_mut_u64(sig.params[0].1) || !is_mut_u64(sig.params[1].1) {
        return false;
    }
    matches!(
        *c.types.get(sig.params[4].1),
        Ty::Ptr { is_const: false, inner } if matches!(*c.types.get(inner), Ty::Array { inner: elem, len: 5 } if elem == c.types.u64_)
    )
}

pub(crate) fn is_capture_proc(f: &MirFn) -> bool {
    f.is_std_capture
}

pub(crate) fn has_capture_proc(prog: &MirProgram, live: &[bool]) -> bool {
    prog.fns.iter().enumerate().any(|(i, f)| live[i] && is_capture_proc(f))
}

pub(crate) fn emit_capture_body(s: &mut String, f: &MirFn, fpp: &[bool]) {
    s.push_str("{\n return (uint64_t)qq_capture_proc(");
    for (i, &p) in f.params.iter().enumerate() {
        if i > 0 { s.push(','); }
        if fpp[i] { s.push_str("(uint64_t)(uintptr_t)"); }
        s.push('r');
        super::push_u64(s, u64::from(p.0));
    }
    s.push_str(");\n}\n");
}

/// C11 `qq_chmod_exec`: preserves existing permission bits, sets execute bits only where
/// read bits exist, and rejects final symlinks including trailing `/` or `/.` aliases.
pub(crate) const C11_CHMOD_EXEC: &str = "\
static int64_t qq_chmod_exec(uint64_t p, uint64_t n) {
 if (!n || n == UINT64_MAX) return -1;
 const uint8_t *b = (const uint8_t*)(uintptr_t)p;
 for (uint64_t i = 0; i < n; i++) if (!b[i]) return -1;
 uint64_t t = n; int need_dir = 0;
 while (t > 1) {
  if (b[t - 1] == '/') { need_dir = 1; t--; }
  else if (t >= 2 && b[t - 2] == '/' && b[t - 1] == '.') { need_dir = 1; t -= 2; }
  else break;
 }
 if (!t && b[0] == '/') t = 1;
 char *r = qq_cstr(p, t);
 int64_t rc = -1;
#ifdef _WIN32
 DWORD attr = GetFileAttributesA(r);
 if (attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_REPARSE_POINT) && (!need_dir || (attr & FILE_ATTRIBUTE_DIRECTORY))) rc = 0;
#elif defined(__linux__)
 int fd = open(r, O_PATH | O_NOFOLLOW | O_CLOEXEC);
 if (fd >= 0) {
  struct stat st;
  if (fstat(fd, &st) == 0 && !S_ISLNK(st.st_mode) && (!need_dir || S_ISDIR(st.st_mode))) {
   mode_t m = (st.st_mode & 07777) | ((st.st_mode & 0444) >> 2);
   char fp[64];
   snprintf(fp, sizeof(fp), \"/proc/self/fd/%d\", fd);
   if (chmod(fp, m) == 0) rc = 0;
   else if (errno == ENOENT || errno == ENOTDIR) {
    int rfd = open(r, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (rfd >= 0) {
     struct stat st2;
     if (fstat(rfd, &st2) == 0 && !S_ISLNK(st2.st_mode) && st2.st_dev == st.st_dev && st2.st_ino == st.st_ino && fchmod(rfd, m) == 0) rc = 0;
     close(rfd);
    }
   }
  }
  close(fd);
 }
#elif defined(__APPLE__)
 int fd = open(r, O_EVTONLY | O_NOFOLLOW | O_CLOEXEC);
 if (fd >= 0) {
  struct stat st;
  if (fstat(fd, &st) == 0 && !S_ISLNK(st.st_mode) && (!need_dir || S_ISDIR(st.st_mode))) {
   mode_t m = (st.st_mode & 07777) | ((st.st_mode & 0444) >> 2);
   if (fchmod(fd, m) == 0) rc = 0;
  }
  close(fd);
 }
#else
 int fd = open(r, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
 if (fd >= 0) {
  struct stat st;
  if (fstat(fd, &st) == 0 && !S_ISLNK(st.st_mode) && (!need_dir || S_ISDIR(st.st_mode))) {
   mode_t m = (st.st_mode & 07777) | ((st.st_mode & 0444) >> 2);
   if (fchmod(fd, m) == 0) rc = 0;
  }
  close(fd);
 }
#endif
 free(r); return rc;
}
";

/// C11 `qq_capture_proc`: pipe-based streaming capture with concurrent poll draining,
/// live per-stream `max_bytes` enforcement, immediate SIGKILL + reap on overflow, zero temp files.
pub(crate) const C11_CAPTURE_PROC: &str = "\
static int qq_pipe_cloexec(int fds[2]) {
#if defined(__linux__) || defined(__FreeBSD__)
 if (pipe2(fds, O_CLOEXEC) != 0) { fds[0] = -1; fds[1] = -1; return -1; }
 return 0;
#else
 if (pipe(fds) != 0) { fds[0] = -1; fds[1] = -1; return -1; }
 if (fcntl(fds[0], F_SETFD, FD_CLOEXEC) != 0 || fcntl(fds[1], F_SETFD, FD_CLOEXEC) != 0) {
  close(fds[0]); close(fds[1]); fds[0] = -1; fds[1] = -1; return -1;
 }
 return 0;
#endif
}
static int qq_cap_grow(uint8_t **buf, uint64_t *cap, uint64_t need) {
 if (need <= *cap) return 0;
 if (need > ((uint64_t)((size_t)-1) >> 1)) return -1;
 uint64_t nc = *cap ? *cap : 4096;
 while (nc < need) { if (nc > (((uint64_t)((size_t)-1) >> 1) >> 1)) { nc = need; break; } nc *= 2; }
 uint8_t *q = (uint8_t*)realloc(*buf, (size_t)nc);
 if (!q) return -1;
 *buf = q; *cap = nc; return 0;
}
static int64_t qq_capture_proc(uint64_t ptrs, uint64_t lens, uint64_t argc, uint64_t max_b, uint64_t out_p) {
 uint64_t res[5] = {0, 0, 0, 0, 0};
 if (!out_p) return -1;
 memcpy((void*)(uintptr_t)out_p, res, sizeof(res));
 if (!argc || argc >= ((uint64_t)((size_t)-1) / sizeof(char*)) - 1) return -1;
 char **av = (char**)malloc(((size_t)argc + 1) * sizeof(char*));
 if (!av) return -3;
 for (uint64_t i = 0; i < argc; i++) {
  uint64_t pi, li;
  memcpy(&pi, (const uint8_t*)(uintptr_t)ptrs + i * 8, 8);
  memcpy(&li, (const uint8_t*)(uintptr_t)lens + i * 8, 8);
  av[i] = qq_cstr(pi, li);
 }
 av[argc] = NULL;
 int op[2] = {-1, -1}, ep[2] = {-1, -1}, xp[2] = {-1, -1};
 if (qq_pipe_cloexec(op) != 0 || qq_pipe_cloexec(ep) != 0 || qq_pipe_cloexec(xp) != 0) {
  if (op[0] >= 0) { close(op[0]); close(op[1]); }
  if (ep[0] >= 0) { close(ep[0]); close(ep[1]); }
  if (xp[0] >= 0) { close(xp[0]); close(xp[1]); }
  for (uint64_t i = 0; i < argc; i++) free(av[i]);
  free(av); return -3;
 }
 fflush(stdout); fflush(stderr);
 pid_t pid = fork();
 if (pid < 0) {
  close(op[0]); close(op[1]); close(ep[0]); close(ep[1]); close(xp[0]); close(xp[1]);
  for (uint64_t i = 0; i < argc; i++) free(av[i]);
  free(av); return -1;
 }
 if (pid == 0) {
  close(op[0]); close(ep[0]); close(xp[0]);
  int xw = xp[1], ow = op[1], ew = ep[1];
  if (xw <= 2) { int nfd = fcntl(xw, F_DUPFD_CLOEXEC, 3); if (nfd < 0) _exit(127); close(xw); xw = nfd; }
  if (ew == 1) { int nfd = fcntl(ew, F_DUPFD_CLOEXEC, 3); if (nfd < 0) { char b = 1; (void)write(xw, &b, 1); _exit(127); } close(ew); ew = nfd; }
  int r1 = (ow == 1) ? fcntl(1, F_SETFD, 0) : 0;
  if (ow != 1) { do { r1 = dup2(ow, 1); } while (r1 < 0 && errno == EINTR); }
  int r2 = (ew == 2) ? fcntl(2, F_SETFD, 0) : 0;
  if (ew != 2) { do { r2 = dup2(ew, 2); } while (r2 < 0 && errno == EINTR); }
  if (ow > 2) close(ow);
  if (ew > 2) close(ew);
  if (r1 >= 0 && r2 >= 0) execvp(av[0], av);
  char b = 1; ssize_t wrc; do { wrc = write(xw, &b, 1); } while (wrc < 0 && errno == EINTR);
  (void)wrc; _exit(127);
 }
 close(op[1]); close(ep[1]); close(xp[1]);
 for (uint64_t i = 0; i < argc; i++) free(av[i]);
 free(av);
 char xb = 0; ssize_t xr;
 do { xr = read(xp[0], &xb, 1); } while (xr < 0 && errno == EINTR);
 close(xp[0]);
 if (xr != 0) {
  close(op[0]); close(ep[0]);
  int st = 0; pid_t wr; do { wr = waitpid(pid, &st, 0); } while (wr < 0 && errno == EINTR);
  return -1;
 }
 uint8_t *buf[2] = {NULL, NULL}; uint64_t len[2] = {0, 0}, cap[2] = {0, 0};
 int rfd[2] = {op[0], ep[0]};
 int64_t rc = 0;
 uint8_t tmp[8192];
 while (rfd[0] >= 0 || rfd[1] >= 0) {
  struct pollfd pf[2]; int map[2]; nfds_t nf = 0;
  for (int i = 0; i < 2; i++) if (rfd[i] >= 0) { pf[nf].fd = rfd[i]; pf[nf].events = POLLIN; pf[nf].revents = 0; map[nf++] = i; }
  int pr = poll(pf, nf, -1);
  if (pr < 0) { if (errno == EINTR) continue; rc = -3; break; }
  for (nfds_t k = 0; k < nf; k++) {
   int i = map[k];
   if (!(pf[k].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL))) continue;
   ssize_t got;
   do { got = read(rfd[i], tmp, sizeof(tmp)); } while (got < 0 && errno == EINTR);
   if (got < 0) { rc = -3; break; }
   if (got == 0) { close(rfd[i]); rfd[i] = -1; continue; }
   uint64_t g = (uint64_t)got;
   if (g > max_b || len[i] > max_b - g) { rc = -2; break; }
   if (qq_cap_grow(&buf[i], &cap[i], len[i] + g) != 0) { rc = -3; break; }
   memcpy(buf[i] + len[i], tmp, (size_t)g);
   len[i] += g;
  }
  if (rc != 0) break;
 }
 if (rfd[0] >= 0) close(rfd[0]);
 if (rfd[1] >= 0) close(rfd[1]);
 if (rc != 0) kill(pid, SIGKILL);
 int st = 0; pid_t wr;
 do { wr = waitpid(pid, &st, 0); } while (wr < 0 && errno == EINTR);
 if (rc != 0) { free(buf[0]); free(buf[1]); return rc; }
 if (wr < 0 || (!WIFEXITED(st) && !WIFSIGNALED(st))) { free(buf[0]); free(buf[1]); return -1; }
 int64_t code = WIFEXITED(st) ? WEXITSTATUS(st) : -WTERMSIG(st);
 res[0] = (uint64_t)(uintptr_t)buf[0]; res[1] = len[0];
 res[2] = (uint64_t)(uintptr_t)buf[1]; res[3] = len[1];
 res[4] = (uint64_t)code;
 memcpy((void*)(uintptr_t)out_p, res, sizeof(res));
 return 0;
}
";

pub(super) const C11_CPU_COUNT: &str = r"#if defined(_WIN32)
#include <windows.h>
#elif defined(__linux__)
#include <sched.h>
#endif
static uint64_t qq_cpu_count(void){
#if defined(_WIN32)
 DWORD n=GetActiveProcessorCount(0xffff);
#elif defined(__linux__) && defined(CPU_COUNT_S)
 cpu_set_t mask[64];
 int n=0;
 for(size_t len=sizeof(mask[0]);len<=sizeof(mask);len*=2){
  if(sched_getaffinity(0,len,mask)==0){n=CPU_COUNT_S(len,mask);break;}
 }
#else
 long n=sysconf(_SC_NPROCESSORS_ONLN);
#endif
 return n>0?(uint64_t)n:1ULL;
}
";
