//! Host process capture and symlink-safe executable chmod for the Stage 0 interpreter.

use super::{Vm, addr_to_off};
use std::io::Read;
#[cfg(unix)]
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

#[cfg(unix)]
fn trim_no_follow(bytes: &[u8]) -> Option<(&[u8], bool)> {
    if bytes.is_empty() || bytes.contains(&0) {
        return None;
    }
    let mut n = bytes.len();
    let mut need_dir = false;
    while n > 1 {
        if bytes[n - 1] == b'/' {
            need_dir = true;
            n -= 1;
        } else if n >= 2 && bytes[n - 2] == b'/' && bytes[n - 1] == b'.' {
            need_dir = true;
            n -= 2;
        } else {
            break;
        }
    }
    if n == 0 && bytes[0] == b'/' {
        n = 1;
    }
    Some((&bytes[..n], need_dir))
}

#[cfg(target_os = "linux")]
pub(crate) fn chmod_exec_no_follow(p: &Path) -> bool {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    let Some((trimmed, need_dir)) = trim_no_follow(p.as_os_str().as_bytes()) else {
        return false;
    };
    let Ok(cpath) = CString::new(trimmed) else {
        return false;
    };
    unsafe extern "C" {
        fn open(path: *const std::ffi::c_char, oflag: i32, ...) -> i32;
        fn chmod(path: *const std::ffi::c_char, mode: u32) -> i32;
        fn close(fd: i32) -> i32;
    }
    // Linux x86_64/rv64 vs arm64 differ on O_NOFOLLOW (0x20000 vs 0x8000).
    #[cfg(target_arch = "aarch64")]
    const O_NOFOLLOW: i32 = 0x8000;
    #[cfg(not(target_arch = "aarch64"))]
    const O_NOFOLLOW: i32 = 0x20000;
    const O_CLOEXEC: i32 = 0x80000;
    const O_PATH: i32 = 0x200000;
    // SAFETY: `cpath` is NUL-terminated.
    let fd = unsafe { open(cpath.as_ptr(), O_PATH | O_NOFOLLOW | O_CLOEXEC) };
    if fd < 0 {
        return false;
    }
    let proc_path = format!("/proc/self/fd/{fd}");
    let ok = std::fs::metadata(&proc_path).ok().is_some_and(|m| {
        if m.file_type().is_symlink() || (need_dir && !m.is_dir()) {
            return false;
        }
        let mode = m.mode() & 0o7777;
        let next = mode | ((mode & 0o444) >> 2);
        let Ok(cproc) = CString::new(proc_path.as_str()) else {
            return false;
        };
        // SAFETY: `cproc` is a valid NUL-terminated procfs path for `fd`.
        unsafe { chmod(cproc.as_ptr(), next) == 0 }
    });
    // SAFETY: `fd` was returned by `open`.
    unsafe {
        close(fd);
    }
    ok
}

#[cfg(all(unix, not(target_os = "linux")))]
pub(crate) fn chmod_exec_no_follow(p: &Path) -> bool {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    let Some((trimmed, need_dir)) = trim_no_follow(p.as_os_str().as_bytes()) else {
        return false;
    };
    let Ok(cpath) = CString::new(trimmed) else {
        return false;
    };
    unsafe extern "C" {
        fn open(path: *const std::ffi::c_char, oflag: i32, ...) -> i32;
        fn fchmod(fd: i32, mode: u32) -> i32;
    }
    #[cfg(target_os = "macos")]
    const FLAGS: i32 = 0x8000 | 0x0100 | 0x0100_0000; // O_EVTONLY | O_NOFOLLOW | O_CLOEXEC
    #[cfg(not(target_os = "macos"))]
    const FLAGS: i32 = 0x20000 | 0x800 | 0x80000; // O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC
    // SAFETY: `cpath` is NUL-terminated.
    let fd = unsafe { open(cpath.as_ptr(), FLAGS) };
    if fd < 0 {
        return false;
    }
    // SAFETY: `fd` is an open file descriptor owned by this scope.
    let file = unsafe { <std::fs::File as std::os::unix::io::FromRawFd>::from_raw_fd(fd) };
    file.metadata().ok().is_some_and(|m| {
        if m.file_type().is_symlink() || (need_dir && !m.is_dir()) {
            return false;
        }
        let mode = m.mode() & 0o7777;
        let next = mode | ((mode & 0o444) >> 2);
        // SAFETY: `fd` remains open while `file` is alive.
        unsafe { fchmod(fd, next) == 0 }
    })
}

#[cfg(not(unix))]
pub(crate) fn chmod_exec_no_follow(p: &Path) -> bool {
    let Ok(m) = std::fs::symlink_metadata(p) else {
        return false;
    };
    !m.file_type().is_symlink()
}

impl Vm<'_> {
    pub(crate) fn rt_capture_proc(&mut self, args: &[u64]) -> Option<u64> {
        self.require_os()?;
        if args.len() != 5 {
            return Some((-1i64) as u64);
        }
        let (ptrs, lens, argc, max_b, out_p) = (args[0], args[1], args[2], args[3], args[4]);
        let out_off = self.tr(addr_to_off(out_p, 40), 0x20)?;
        self.check_live(out_off, 40)?;
        self.check_write(out_off, 40)?;
        self.mem[out_off..out_off + 40].fill(0);
        let n = self.tr(usize::try_from(argc).ok(), 0x20)?;
        if n == 0 {
            return Some((-1i64) as u64);
        }
        let bytes = self.tr(n.checked_mul(8), 0x20)?;
        let po = self.slice_range(ptrs, bytes as u64)?.start;
        let lo = self.slice_range(lens, bytes as u64)?.start;
        let mut cmd_args = Vec::with_capacity(n);
        for i in 0..n {
            let (p, l) = (self.read_u64_at(po + i * 8), self.read_u64_at(lo + i * 8));
            cmd_args.push(self.read_string(p, l)?);
        }
        let Ok(mut child) = Command::new(&cmd_args[0])
            .args(&cmd_args[1..])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        else {
            return Some((-1i64) as u64);
        };
        let cap = usize::try_from(max_b).unwrap_or(usize::MAX);
        let hit = Arc::new(AtomicBool::new(false));
        let out = child.stdout.take();
        let err = child.stderr.take();
        let child = Arc::new(Mutex::new(child));
        let spawn_rd = |r: Box<dyn Read + Send>, hit: Arc<AtomicBool>| {
            let child = Arc::clone(&child);
            std::thread::spawn(move || drain_capture(r, cap, &hit, &child))
        };
        let t_out = out.map(|r| spawn_rd(Box::new(r), Arc::clone(&hit)));
        let t_err = err.map(|r| spawn_rd(Box::new(r), Arc::clone(&hit)));
        let (rc_o, buf_o) = t_out.map_or((0, Vec::new()), |t| t.join().unwrap_or((-3, Vec::new())));
        let (rc_e, buf_e) = t_err.map_or((0, Vec::new()), |t| t.join().unwrap_or((-3, Vec::new())));
        if rc_o != 0 || rc_e != 0 {
            let mut child = child.lock().unwrap_or_else(|p| p.into_inner());
            let _ = child.kill();
            let _ = child.wait();
            let code = if rc_o == -2 || rc_e == -2 {
                -2i64
            } else {
                -3i64
            };
            return Some(code as u64);
        }
        let st = child.lock().unwrap_or_else(|p| p.into_inner()).wait();
        let Ok(st) = st else {
            return Some((-1i64) as u64);
        };
        let code = st.code();
        #[cfg(unix)]
        let code = code.or_else(|| st.signal().map(|sig| -sig));
        let Some(code) = code else {
            return Some((-1i64) as u64);
        };
        #[cfg(windows)]
        let code = u64::from(code as u32);
        #[cfg(not(windows))]
        let code = i64::from(code) as u64;
        let op = self.alloc_guest_bytes(&buf_o)?;
        let ep = self.alloc_guest_bytes(&buf_e)?;
        let words = [
            op,
            buf_o.len() as u64,
            ep,
            buf_e.len() as u64,
            code,
        ];
        for (i, w) in words.iter().enumerate() {
            self.mem[out_off + i * 8..out_off + i * 8 + 8].copy_from_slice(&w.to_le_bytes());
        }
        Some(0)
    }

    fn alloc_guest_bytes(&mut self, data: &[u8]) -> Option<u64> {
        if data.is_empty() {
            return Some(0);
        }
        let ptr = self.alloc_usize(data.len())?;
        let off = self.tr(addr_to_off(ptr, data.len()), 0x20)?;
        self.mem[off..off + data.len()].copy_from_slice(data);
        Some(ptr)
    }
}

fn drain_capture(
    mut r: impl Read,
    cap: usize,
    hit: &AtomicBool,
    child: &Mutex<Child>,
) -> (i64, Vec<u8>) {
    let mut out = Vec::new();
    let mut tmp = [0u8; 8192];
    loop {
        match r.read(&mut tmp) {
            Ok(0) => return (0, out),
            Ok(k) => {
                if hit.load(Ordering::Acquire) {
                    return (-2, Vec::new());
                }
                if k > cap || out.len() > cap - k {
                    hit.store(true, Ordering::Release);
                    stop_capture_child(child);
                    return (-2, Vec::new());
                }
                out.extend_from_slice(&tmp[..k]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => {
                stop_capture_child(child);
                return (-3, Vec::new());
            }
        }
    }
}

fn stop_capture_child(child: &Mutex<Child>) {
    let mut child = child.lock().unwrap_or_else(|p| p.into_inner());
    let _ = child.kill();
}

#[cfg(test)]
mod tests {
    use super::drain_capture;
    use std::io::{self, Read};
    use std::process::{Command, Stdio};
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    struct FailingReader;

    impl Read for FailingReader {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("injected reader failure"))
        }
    }

    #[test]
    fn reader_error_kills_child_before_peer_join() {
        if let Some(ready) = std::env::var_os("QQ_CAPTURE_HOLD_PIPES_READY") {
            std::fs::write(ready, b"ready").expect("write pipe holder readiness");
            std::thread::sleep(Duration::from_secs(10));
            return;
        }
        let executable = std::env::current_exe().expect("test executable");
        let ready = std::env::temp_dir().join(format!("qq_capture_ready_{}", std::process::id()));
        let _ = std::fs::remove_file(&ready);
        let child = Command::new(executable)
            .args(["reader_error_kills_child_before_peer_join", "--nocapture"])
            .env("QQ_CAPTURE_HOLD_PIPES_READY", &ready)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn pipe holder");
        let mut child = child;
        let peer = child.stdout.take().expect("child stdout");
        drop(child.stderr.take());
        let deadline = Instant::now() + Duration::from_secs(5);
        while !ready.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        if !ready.exists() {
            let _ = child.kill();
            let _ = child.wait();
            panic!("pipe holder did not start");
        }
        let _ = std::fs::remove_file(ready);
        let child = Arc::new(Mutex::new(child));
        let hit = Arc::new(AtomicBool::new(false));
        let failed_child = Arc::clone(&child);
        let failed_hit = Arc::clone(&hit);
        let failed = std::thread::spawn(move || {
            drain_capture(FailingReader, usize::MAX, &failed_hit, &failed_child)
        });
        let peer_child = Arc::clone(&child);
        let peer_hit = Arc::clone(&hit);
        let (finished, peer_result) = std::sync::mpsc::sync_channel(1);
        let blocked = std::thread::spawn(move || {
            let result = drain_capture(peer, usize::MAX, &peer_hit, &peer_child);
            let _ = finished.send(result);
        });

        assert_eq!(failed.join().expect("failing reader thread").0, -3);
        let released = peer_result.recv_timeout(Duration::from_secs(5));
        if released.is_err() {
            let _ = child.lock().unwrap_or_else(|p| p.into_inner()).kill();
        }
        blocked.join().expect("peer reader thread");
        let status = {
            let mut child = child.lock().unwrap_or_else(|p| p.into_inner());
            child.wait()
        };
        assert_eq!(
            released
                .expect("peer stream closed after child cancellation")
                .0,
            0
        );
        assert!(!status.expect("wait for killed child").success());
    }
}
