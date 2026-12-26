//! Translate interpreter socket IDs and readiness bits for the host poll API.

use crate::interp::Vm;

#[cfg(any(unix, windows))]
mod host {
    use super::Vm;
    use crate::interp_rt::GuestSock;
    use std::io::{self, ErrorKind};
    #[cfg(unix)]
    use std::os::fd::AsRawFd;
    #[cfg(windows)]
    use std::os::windows::io::AsRawSocket;
    use std::time::Instant;

    const MAX_WATCHES: usize = 256;

    #[cfg(unix)]
    type Socket = i32;
    #[cfg(windows)]
    type Socket = usize;

    const SKIP_SOCKET: Socket = !0;

    #[cfg_attr(windows, derive(Clone, Copy))]
    #[repr(C)]
    struct PollFd {
        fd: Socket,
        events: i16,
        revents: i16,
    }

    struct Events {
        read: i16,
        readable: i16,
        write: i16,
        error: i16,
        hangup: i16,
    }

    #[cfg(unix)]
    const EVENTS: Events = Events { read: 0x1, readable: 0x1, write: 0x4, error: 0x28, hangup: 0x10 };
    #[cfg(windows)]
    const EVENTS: Events = Events { read: 0x100, readable: 0x300, write: 0x10, error: 0x5, hangup: 0x2 };

    fn socket_fd(sock: &GuestSock) -> Socket {
        #[cfg(unix)]
        match sock {
            GuestSock::Listener(s) => s.as_raw_fd(),
            GuestSock::Stream(s) => s.as_raw_fd(),
        }
        #[cfg(windows)]
        match sock {
            GuestSock::Listener(s) => s.as_raw_socket() as Socket,
            GuestSock::Stream(s) => s.as_raw_socket() as Socket,
        }
    }

    #[cfg(unix)]
    fn raw_poll(fds: &mut [PollFd], timeout: i32) -> io::Result<i32> {
        #[cfg(target_os = "macos")]
        type NfdsT = u32;
        #[cfg(not(target_os = "macos"))]
        type NfdsT = std::ffi::c_ulong;
        unsafe extern "C" { fn poll(fds: *mut PollFd, nfds: NfdsT, timeout: i32) -> i32; }
        let ptr = if fds.is_empty() { std::ptr::null_mut() } else { fds.as_mut_ptr() };
        // SAFETY: ptr is null for an empty set or points to all initialized entries.
        let rc = unsafe { poll(ptr, fds.len() as NfdsT, timeout) };
        if rc < 0 { Err(io::Error::last_os_error()) } else { Ok(rc) }
    }

    #[cfg(windows)]
    fn wsapoll(fds: &mut [PollFd], timeout: i32) -> io::Result<i32> {
        const WSAEINTR: i32 = 10004;
        #[link(name = "ws2_32")]
        unsafe extern "system" {
            fn WSAPoll(fds: *mut PollFd, nfds: u32, timeout: i32) -> i32;
            fn WSAGetLastError() -> i32;
        }
        if fds.is_empty() {
            if timeout > 0 { std::thread::sleep(std::time::Duration::from_millis(timeout as u64)); }
            return Ok(0);
        }
        // SAFETY: Rust TCP sockets initialize Winsock and remain owned by the VM.
        // WSAPoll accesses exactly the initialized entries during this call.
        let rc = unsafe { WSAPoll(fds.as_mut_ptr(), fds.len() as u32, timeout) };
        if rc >= 0 { return Ok(rc); }
        // SAFETY: Reads this thread's error from the preceding Winsock call.
        let code = unsafe { WSAGetLastError() };
        if code == WSAEINTR { Err(ErrorKind::Interrupted.into()) }
        else { Err(io::Error::from_raw_os_error(code)) }
    }

    #[cfg(windows)]
    fn raw_poll(fds: &mut [PollFd], timeout: i32) -> io::Result<i32> {
        // Winsock requires valid sockets. Unix poll accepts ignored slots.
        if fds.iter().all(|p| p.fd != SKIP_SOCKET) { return wsapoll(fds, timeout); }
        let mut active: Vec<_> = fds.iter().copied().filter(|p| p.fd != SKIP_SOCKET).collect();
        let rc = wsapoll(&mut active, timeout)?;
        for (p, ready) in fds.iter_mut().filter(|p| p.fd != SKIP_SOCKET).zip(active) {
            p.revents = ready.revents;
        }
        Ok(rc)
    }

    fn poll(fds: &mut [PollFd], timeout: i32) -> io::Result<i32> {
        let start = Instant::now();
        let mut ms = timeout;
        loop {
            match raw_poll(fds, ms) {
                Err(e) if e.kind() == ErrorKind::Interrupted => {
                    let elapsed = start.elapsed().as_millis();
                    if elapsed >= timeout as u128 { return Ok(0); }
                    ms = timeout - elapsed as i32;
                }
                result => return result,
            }
        }
    }

    fn decode(revents: i16) -> u64 {
        u64::from(revents & EVENTS.readable != 0) | (u64::from(revents & EVENTS.write != 0) << 1)
            | (u64::from(revents & EVENTS.error != 0) << 2) | (u64::from(revents & EVENTS.hangup != 0) << 3)
    }

    impl Vm<'_> {
        pub(crate) fn rt_poll_fds(&mut self, fp: u64, ep: u64, rp: u64, n: u64, to: u64) -> Option<u64> {
            if n > MAX_WATCHES as u64 { return self.trap(0x22); }
            let bytes = n * 8;
            let (fr, er, rr) = (self.slice_range(fp, bytes)?, self.slice_range(ep, bytes)?, self.slice_range(rp, bytes)?);
            self.check_write(rr.start, rr.len())?;
            self.charge(1 + n)?;
            let mut fds = Vec::with_capacity(n as usize);
            let mut bad = Vec::with_capacity(n as usize);
            let mut missing = 0;
            for i in (0..bytes as usize).step_by(8) {
                let gfd = self.read_u64_at(fr.start + i) as i64;
                let ev = self.read_u64_at(er.start + i);
                let fd = if gfd < 0 { SKIP_SOCKET } else { self.socks.get(&gfd).map_or(SKIP_SOCKET, socket_fd) };
                let is_bad = gfd >= 0 && fd == SKIP_SOCKET;
                if is_bad { missing += 1; }
                bad.push(is_bad);
                let events = (if ev & 1 != 0 { EVENTS.read } else { 0 })
                    | (if ev & 2 != 0 { EVENTS.write } else { 0 });
                fds.push(PollFd { fd, events, revents: 0 });
            }
            let ti = to as i64;
            let timeout = if missing != 0 { 0 } else if !(0..=10_000).contains(&ti) { 10_000 } else { ti as i32 };
            let Ok(rc) = poll(&mut fds, timeout) else { return Some(u64::MAX); };
            // Count guest watches for Winsock because duplicate sockets can inflate its count.
            #[cfg(windows)]
            let mut ready_count = 0;
            for ((entry, is_bad), out) in fds.into_iter().zip(bad).zip(self.mem[rr].as_chunks_mut::<8>().0.iter_mut()) {
                let ready: u64 = if is_bad { 4 } else if rc == 0 { 0 } else { decode(entry.revents) };
                #[cfg(windows)]
                if ready != 0 { ready_count += 1; }
                *out = ready.to_le_bytes();
            }
            #[cfg(unix)]
            let ready_count = rc as u64 + missing;
            Some(ready_count)
        }
    }
}

#[cfg(not(any(unix, windows)))]
impl Vm<'_> {
    pub(crate) fn rt_poll_fds(&mut self, _: u64, _: u64, _: u64, _: u64, _: u64) -> Option<u64> {
        self.trap(0x1f)
    }
}
