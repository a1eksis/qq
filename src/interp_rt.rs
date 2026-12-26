//! OS filesystem, process, environment, and float-formatting runtime helpers for `interp::Vm`.

use crate::interp::{MAX_FDS, MAX_OUT_BYTES, MAX_SOCKS, MEM_BASE, SOCK_FD_BASE, Vm, addr_to_off, ok_i64};
use crate::mir::TRAP_OOM;
use std::borrow::Cow;
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream, ToSocketAddrs};
use std::ops::Range;
use std::path::Path;
use std::process::{Command, Stdio};

mod clock;
mod heap;
mod stdin;
pub(crate) use clock::clock_ms;
pub(crate) use stdin::read_stdin;

pub(crate) enum GuestSock {
    Listener(TcpListener),
    Stream(TcpStream),
}

pub(crate) fn next_free_fd<T>(map: &HashMap<i64, T>, base: i64, cap: usize) -> Option<i64> {
    (base..base + cap as i64).find(|k| !map.contains_key(k))
}

fn path_from_bytes(bytes: &[u8]) -> Cow<'_, Path> {
    #[cfg(unix)]
    {
        use std::{ffi::OsStr, os::unix::ffi::OsStrExt};
        Cow::Borrowed(Path::new(OsStr::from_bytes(bytes)))
    }
    #[cfg(not(unix))]
    match String::from_utf8_lossy(bytes) {
        Cow::Borrowed(text) => Cow::Borrowed(Path::new(text)),
        Cow::Owned(text) => Cow::Owned(text.into()),
    }
}

// Keep the same byte budget for captures and CLI runs. A failed host write
// is a guest I/O error, distinct from exhausting the interpreter output limit.
pub(crate) fn append(streams: &mut [Vec<u8>; 2], live: bool, is_err: bool, bytes: &[u8], nl: bool, raw: bool) -> Option<u64> {
    let dst = &mut streams[usize::from(is_err)];
    let start = dst.len();
    if bytes.len() + usize::from(nl) > MAX_OUT_BYTES - start { return None; }
    dst.extend_from_slice(bytes);
    if nl { dst.push(b'\n'); }
    if !live || start == dst.len() { return Some(bytes.len() as u64); }
    // The stdout line buffer can hide EPIPE or an actual short write from write_fd.
    #[cfg(unix)]
    if raw {
        unsafe extern "C" { fn write(fd: i32, p: *const std::ffi::c_void, n: usize) -> isize; }
        loop {
            // SAFETY: bytes is a live slice for the entire synchronous write.
            let n = unsafe { write(if is_err { 2 } else { 1 }, bytes.as_ptr().cast(), bytes.len()) };
            if n > 0 { dst.truncate(start + n as usize); }
            if n >= 0 || std::io::Error::last_os_error().kind() != ErrorKind::Interrupted { return Some(n as u64); }
        }
    }
    let send = |w: &mut dyn Write| -> std::io::Result<usize> {
        let n = if raw { w.write(bytes)? } else { w.write_all(&dst[start..])?; bytes.len() };
        w.flush()?;
        Ok(n)
    };
    let r = if is_err { send(&mut std::io::stderr().lock()) } else { send(&mut std::io::stdout().lock()) };
    Some(r.map_or(u64::MAX, |n| n as u64))
}

impl Vm<'_> {
    pub(crate) fn read_path(&mut self, ptr: u64, len: u64) -> Option<Cow<'_, Path>> {
        let r = self.slice_range(ptr, len)?;
        Some(path_from_bytes(&self.mem[r]))
    }

    pub(crate) fn check_live(&mut self, off: usize, len: usize) -> Option<()> {
        if len == 0 { return Some(()); }
        let end = off + len;
        if end <= self.heap_base || off >= (self.sp - MEM_BASE) as usize { return Some(()); }
        if off < self.heap_base || end > (self.heap_end - MEM_BASE) as usize { return self.trap(0x20); }
        let (mut b, mut e) = (off - self.heap_base, end - self.heap_base);
        while b < e && b & 7 != 0 {
            if self.heap_live[b >> 3] & (1u8 << (b & 7)) == 0 { return self.trap(0x20); }
            b += 1;
        }
        while b < e && e & 7 != 0 {
            e -= 1;
            if self.heap_live[e >> 3] & (1u8 << (e & 7)) == 0 { return self.trap(0x20); }
        }
        if b < e && self.heap_live[b >> 3..e >> 3].iter().any(|&byte| byte != 0xff) { return self.trap(0x20); }
        Some(())
    }

    fn mark_live(&mut self, ptr: u64, delta: usize, len: usize, live: bool) {
        if len == 0 { return; }
        let mut b = (ptr - MEM_BASE) as usize + delta - self.heap_base;
        let mut e = b + len;
        while b < e && b & 7 != 0 {
            if live { self.heap_live[b >> 3] |= 1u8 << (b & 7); } else { self.heap_live[b >> 3] &= !(1u8 << (b & 7)); }
            b += 1;
        }
        while b < e && e & 7 != 0 {
            e -= 1;
            if live { self.heap_live[e >> 3] |= 1u8 << (e & 7); } else { self.heap_live[e >> 3] &= !(1u8 << (e & 7)); }
        }
        if b < e { self.heap_live[b >> 3..e >> 3].fill(if live { 0xff } else { 0 }); }
    }

    fn poison_range(&mut self, ptr: u64, delta: usize, len: usize) {
        if len == 0 { return; }
        self.mark_live(ptr, delta, len, false);
        let off = (ptr - MEM_BASE) as usize + delta;
        self.mem[off..off + len].fill(0xfe);
    }

    pub(crate) fn free(&mut self, ptr: u64) -> Option<()> {
        if ptr == 0 { return Some(()); }
        let Some((old_len, cap)) = self.live.remove(&ptr) else { return self.trap(0x20) };
        self.poison_range(ptr, 0, old_len);
        self.free_list.push((ptr, cap));
        Some(())
    }

    pub(crate) fn realloc_u64(&mut self, ptr: u64, size: u64) -> Option<u64> {
        let sz = self.tr(usize::try_from(size).ok(), TRAP_OOM)?;
        if ptr == 0 { return self.alloc_usize(sz); }
        let Some((old_len, old_cap)) = self.live.get(&ptr).copied() else { return self.trap(0x20) };
        let cap = if sz == 0 { None }
            else if old_cap >= sz { Some(old_cap) }
            else { self.grow_live_frontier(ptr, old_cap, sz) };
        if let Some(cap) = cap {
            if sz < old_len { self.poison_range(ptr, sz, old_len - sz); }
            else if sz > old_len { self.mark_live(ptr, old_len, sz - old_len, true); }
            self.live.insert(ptr, (sz, cap));
            return Some(ptr);
        }
        let new_ptr = self.alloc_usize(sz)?;
        let copy_n = old_len.min(sz);
        if copy_n > 0 {
            let src = self.tr(addr_to_off(ptr, copy_n), 0x20)?;
            let dst = self.tr(addr_to_off(new_ptr, copy_n), 0x20)?;
            self.mem.copy_within(src..src + copy_n, dst);
        }
        self.free(ptr)?;
        Some(new_ptr)
    }

    fn alloc_opt_bytes(&mut self, bytes: Option<&[u8]>, out_len_ptr: u64) -> Option<u64> {
        let Some(bytes) = bytes else {
            self.write_u64_opt(out_len_ptr, 0)?;
            return Some(0);
        };
        let total = self.tr(bytes.len().checked_add(1), TRAP_OOM)?;
        let dst = self.alloc_usize(total)?;
        let off = self.tr(addr_to_off(dst, total), 0x20)?;
        self.mem[off..off + bytes.len()].copy_from_slice(bytes);
        self.mem[off + bytes.len()] = 0;
        self.write_u64_opt(out_len_ptr, bytes.len() as u64)?;
        Some(dst)
    }

    pub(crate) fn rt_open_fd(&mut self, ptr: u64, len: u64, flags: u64, mode: u64) -> Option<u64> {
        let fd = self.tr(next_free_fd(&self.files, 3, MAX_FDS), 0x22)?;
        let path = self.read_path(ptr, len)?;
        let mut opts = OpenOptions::new();
        match flags {
            0 => { opts.read(true); }
            1 => { opts.write(true).create(true).truncate(true); }
            2 => { opts.read(true).write(true).create(true); }
            3 => { opts.write(true).create(true).append(true); }
            4 => { opts.write(true).create_new(true); }
            5 => { opts.read(true).write(true); }
            _ => return Some(u64::MAX),
        }
        #[cfg(unix)]
        if flags != 0 {
            use std::os::unix::fs::OpenOptionsExt;
            let m = mode as u32;
            opts.mode(if m == 0 { 0o644 } else { m });
        }
        #[cfg(not(unix))]
        let _ = mode;
        Some(match opts.open(path) {
            Ok(file) => { self.files.insert(fd, file); fd as u64 }
            Err(_) => u64::MAX,
        })
    }

    pub(crate) fn rt_run_proc(&mut self, ptrs: u64, lens: u64, argc: u64) -> Option<u64> {
        let n = self.tr(usize::try_from(argc).ok(), 0x20)?;
        if n == 0 { return Some(u64::MAX); }
        let bytes = self.tr(n.checked_mul(8), 0x20)?;
        let po = self.slice_range(ptrs, bytes as u64)?.start;
        let lo = self.slice_range(lens, bytes as u64)?.start;
        let mut cmd_args = Vec::with_capacity(n);
        for i in 0..n {
            let (p, l) = (self.read_u64_at(po + i * 8), self.read_u64_at(lo + i * 8));
            cmd_args.push(self.read_string(p, l)?);
        }
        let Ok(mut child) = Command::new(&cmd_args[0]).args(&cmd_args[1..]).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()
        else { return Some(u64::MAX); };
        let (tx, rx) = std::sync::mpsc::channel();
        let spawn_rd = |is_err: bool, r: Box<dyn Read + Send>, tx: std::sync::mpsc::Sender<(bool, Vec<u8>, bool)>| {
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let _ = r.take((MAX_OUT_BYTES as u64) + 1).read_to_end(&mut buf);
                let over = buf.len() > MAX_OUT_BYTES;
                let _ = tx.send((is_err, buf, over));
            })
        };
        let mut threads = Vec::with_capacity(2);
        if let Some(r) = child.stdout.take() { threads.push(spawn_rd(false, Box::new(r), tx.clone())); }
        if let Some(r) = child.stderr.take() { threads.push(spawn_rd(true, Box::new(r), tx.clone())); }
        drop(tx);
        let (mut out_b, mut err_b) = (Vec::new(), Vec::new());
        for (is_err, buf, over) in rx {
            if over {
                let _ = child.kill();
                let _ = child.wait();
                for t in threads { let _ = t.join(); }
                return self.trap(0x22);
            }
            if is_err { err_b = buf; } else { out_b = buf; }
        }
        for t in threads { let _ = t.join(); }
        let Ok(st) = child.wait() else { return Some(u64::MAX); };
        self.push_out(false, out_b, false)?;
        self.push_out(true, err_b, false)?;
        Some(st.code().map_or(u64::MAX, |c| i64::from(c) as u64))
    }

    pub(crate) fn rt_getenv(&mut self, ptr: u64, len: u64, out_len_ptr: u64) -> Option<u64> {
        let name = self.read_string(ptr, len)?;
        let val = std::env::var_os(&name);
        self.alloc_opt_bytes(val.as_deref().map(std::ffi::OsStr::as_encoded_bytes), out_len_ptr)
    }

    pub(crate) fn rt_path_kind(&mut self, ptr: u64, len: u64) -> Option<u64> {
        let path = self.read_path(ptr, len)?;
        let Ok(meta) = fs::symlink_metadata(path) else { return Some(u64::MAX); };
        let ft = meta.file_type();
        Some(if ft.is_file() { 1 } else if ft.is_dir() { 2 } else if ft.is_symlink() { 3 } else { 0 })
    }

    pub(crate) fn rt_read_dir(&mut self, ptr: u64, len: u64, out_len_ptr: u64, dir: u64) -> Option<u64> {
        let r = self.slice_range(ptr, len)?;
        let listing = self.listing(dir, &self.mem[r]);
        self.alloc_opt_bytes(listing.as_deref(), out_len_ptr)
    }

    pub(crate) fn rt_rename(&mut self, op: u64, on: u64, np: u64, nn: u64) -> Option<u64> {
        let old = self.slice_range(op, on)?;
        let new = self.slice_range(np, nn)?;
        Some(ok_i64(fs::rename(path_from_bytes(&self.mem[old]), path_from_bytes(&self.mem[new])).is_ok()))
    }

    pub(crate) fn rt_real_path(&mut self, ptr: u64, len: u64, out_len_ptr: u64) -> Option<u64> {
        let path = self.read_path(ptr, len)?;
        let canon = fs::canonicalize(path).ok();
        self.alloc_opt_bytes(canon.as_ref().map(|p| p.as_os_str().as_encoded_bytes()), out_len_ptr)
    }

    pub(crate) fn rt_sys_random(&mut self, ptr: u64, len: u64) -> Option<u64> {
        let r = self.slice_range(ptr, len)?;
        self.check_write(r.start, r.len())?;
        if r.is_empty() { return Some(0); }
        Some(ok_i64(crate::sha256::os_random_bytes(&mut self.mem[r])))
    }

    pub(crate) fn rt_sha256_block(&mut self, st_ptr: u64, blk_ptr: u64) -> Option<u64> {
        let sr = self.slice_range(st_ptr, 32)?;
        self.check_write(sr.start, 32)?;
        let br = self.slice_range(blk_ptr, 64)?;
        let mut h = [0u32; 8];
        for (i, slot) in h.iter_mut().enumerate() {
            *slot = u32::from_le_bytes(self.mem[sr.start + i * 4..sr.start + i * 4 + 4].try_into().unwrap());
        }
        let blk: [u8; 64] = self.mem[br].try_into().unwrap();
        crate::sha256::compress(&mut h, &blk);
        for (i, w) in h.iter().enumerate() {
            self.mem[sr.start + i * 4..sr.start + i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        Some(0)
    }

    pub(crate) fn rt_sock_write(&mut self, fd: i64, r: Range<usize>) -> u64 {
        let Some(GuestSock::Stream(s)) = self.socks.get_mut(&fd) else { return u64::MAX; };
        let buf = &self.mem[r];
        if buf.is_empty() { return 0; }
        loop {
            match s.write(buf) {
                Ok(k) => return k as u64,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => return u64::MAX,
            }
        }
    }

    pub(crate) fn rt_sock_read(&mut self, fd: i64, r: Range<usize>) -> u64 {
        let Some(GuestSock::Stream(s)) = self.socks.get_mut(&fd) else { return u64::MAX; };
        let buf = &mut self.mem[r];
        if buf.is_empty() { return 0; }
        loop {
            match s.read(buf) {
                Ok(k) => return k as u64,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => return u64::MAX,
            }
        }
    }

    pub(crate) fn rt_tcp_listen(&mut self, hp: u64, hl: u64, port: u64) -> Option<u64> {
        if port > 65535 { return Some(u64::MAX); }
        let host = self.read_string(hp, hl)?;
        let ip = if host.is_empty() { Ipv4Addr::UNSPECIFIED } else {
            let Ok(ip) = host.parse::<Ipv4Addr>() else { return Some(u64::MAX); };
            ip
        };
        let fd = self.tr(next_free_fd(&self.socks, SOCK_FD_BASE, MAX_SOCKS), 0x22)?;
        let Ok(l) = TcpListener::bind(SocketAddrV4::new(ip, port as u16)) else { return Some(u64::MAX); };
        self.socks.insert(fd, GuestSock::Listener(l));
        Some(fd as u64)
    }

    pub(crate) fn rt_tcp_local_port(&self, fd: i64) -> u64 {
        let addr = match self.socks.get(&fd) {
            Some(GuestSock::Listener(l)) => l.local_addr(),
            Some(GuestSock::Stream(s)) => s.local_addr(),
            None => return u64::MAX,
        };
        addr.map_or(u64::MAX, |a| u64::from(a.port()))
    }

    pub(crate) fn rt_tcp_accept(&mut self, fd: i64) -> Option<u64> {
        if !matches!(self.socks.get(&fd), Some(GuestSock::Listener(_))) { return Some(u64::MAX); }
        let cfd = self.tr(next_free_fd(&self.socks, SOCK_FD_BASE, MAX_SOCKS), 0x22)?;
        let Some(GuestSock::Listener(l)) = self.socks.get(&fd) else { unreachable!() };
        loop {
            match l.accept() {
                Ok((s, _)) => { let _ = s.set_nodelay(true); self.socks.insert(cfd, GuestSock::Stream(s)); return Some(cfd as u64); }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => return Some(u64::MAX),
            }
        }
    }

    pub(crate) fn rt_tcp_connect(&mut self, hp: u64, hl: u64, port: u64, ms: u64) -> Option<u64> {
        use std::net::IpAddr;
        use std::time::{Duration, Instant};
        if port > 65535 || ms > i32::MAX as u64 { return Some(u64::MAX); }
        let host = self.read_string(hp, hl)?;
        if host.is_empty() { return Some(u64::MAX); }
        let fd = self.tr(next_free_fd(&self.socks, SOCK_FD_BASE, MAX_SOCKS), 0x22)?;
        let timeout = Duration::from_millis(ms);
        let dial = |addr, remaining: Duration| if remaining.is_zero() { TcpStream::connect(addr) }
            else { TcpStream::connect_timeout(&addr, remaining) };
        let connected = if let Ok(ip) = host.parse::<IpAddr>() {
            dial(SocketAddr::new(ip, port as u16), timeout).ok()
        } else {
            let Ok(addrs) = (host.as_str(), port as u16).to_socket_addrs() else { return Some(u64::MAX); };
            let start = (ms != 0).then(Instant::now);
            let mut connected = None;
            let addrs = addrs.as_slice();
            for addr in addrs.iter().filter(|a| a.is_ipv4()).chain(addrs.iter().filter(|a| a.is_ipv6())) {
                let remaining = if let Some(start) = start {
                    let left = timeout.saturating_sub(start.elapsed());
                    if left.is_zero() { break; }
                    left
                } else { Duration::ZERO };
                if let Ok(s) = dial(*addr, remaining) { connected = Some(s); break; }
            }
            connected
        };
        let Some(s) = connected else { return Some(u64::MAX); };
        let _ = s.set_nodelay(true);
        self.socks.insert(fd, GuestSock::Stream(s));
        Some(fd as u64)
    }

    pub(crate) fn rt_fd_set_nonblock(&self, fd: i64, nb: u64) -> u64 {
        if !(SOCK_FD_BASE..SOCK_FD_BASE + MAX_SOCKS as i64).contains(&fd) { return u64::MAX; }
        let flag = nb != 0;
        let r = match self.socks.get(&fd) {
            Some(GuestSock::Listener(l)) => l.set_nonblocking(flag),
            Some(GuestSock::Stream(s)) => s.set_nonblocking(flag),
            None => return u64::MAX,
        };
        ok_i64(r.is_ok())
    }
}

mod poll;

pub(crate) fn unix_ms() -> i64 { clock_ms(false).max(-1) }

pub(crate) fn rt_crc32(crc: u64, val: u64, bits: u32) -> u64 {
    let m = if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 };
    let mut c = (crc & 0xffff_ffff) ^ (val & m);
    for _ in 0..bits { c = (c >> 1) ^ if c & 1 != 0 { 0xedb8_8320 } else { 0 }; }
    c
}

/// Format an `f64` matching C `printf("%.15g", v)` identically across platforms.
pub(crate) fn fmt_f64_g15(v: f64) -> String {
    if v.is_nan() { return "nan".into(); }
    if v.is_infinite() { return if v.is_sign_negative() { "-inf" } else { "inf" }.into(); }
    if v == 0.0 { return if v.is_sign_negative() { "-0" } else { "0" }.into(); }
    let sign = if v.is_sign_negative() { "-" } else { "" };
    let sci = format!("{:.14e}", v.abs());
    let Some((mant, exp_s)) = sci.split_once('e') else { return format!("{sign}{sci}"); };
    let Ok(exp) = exp_s.parse::<i32>() else { return format!("{sign}{sci}"); };
    let trimmed = mant.trim_end_matches('0').trim_end_matches('.');
    if !(-4..15).contains(&exp) {
        return format!("{sign}{trimmed}e{exp:+03}");
    }
    let digits = trimmed.replace('.', "");
    if exp < 0 {
        format!("{sign}0.{}{digits}", "0".repeat((-exp - 1) as usize))
    } else {
        let il = (exp + 1) as usize;
        if il >= digits.len() {
            format!("{sign}{digits}{}", "0".repeat(il - digits.len()))
        } else {
            format!("{sign}{}.{}", &digits[..il], &digits[il..])
        }
    }
}
