//! Millisecond clocks. The signed wall clock must distinguish -1 ms from failure.

#[cfg(all(any(target_os = "macos", target_os = "linux"), target_pointer_width = "64"))]
pub(crate) fn clock_ms(boot: bool) -> i64 {
    #[repr(C)]
    struct Timespec { sec: i64, nsec: i64 }
    unsafe extern "C" { fn clock_gettime(id: i32, ts: *mut Timespec) -> i32; }
    let mut ts = Timespec { sec: 0, nsec: 0 };
    // Linux CLOCK_BOOTTIME and Darwin CLOCK_MONOTONIC both count suspended time.
    let id = if !boot { 0 } else if cfg!(target_os = "linux") { 7 } else { 6 };
    // SAFETY: Darwin and Linux LP64 use two signed 64-bit fields.
    if unsafe { clock_gettime(id, &mut ts) } != 0 || !(0..1_000_000_000).contains(&ts.nsec) { return i64::MIN; }
    i64::try_from(i128::from(ts.sec) * 1000 + i128::from(ts.nsec / 1_000_000)).unwrap_or(i64::MIN)
}

#[cfg(not(all(any(target_os = "macos", target_os = "linux"), target_pointer_width = "64")))]
pub(crate) fn clock_ms(boot: bool) -> i64 {
    if boot {
        #[cfg(windows)]
        {
            #[link(name = "kernel32")]
            unsafe extern "system" {
                // SAFETY: No arguments or caller preconditions on supported Windows versions.
                safe fn GetTickCount64() -> u64;
            }
            return i64::try_from(GetTickCount64()).unwrap_or(i64::MIN);
        }
        #[cfg(not(windows))]
        return i64::MIN;
    }
    let ns = match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => d.as_nanos() as i128,
        Err(e) => -(e.duration().as_nanos() as i128),
    };
    i64::try_from(ns.div_euclid(1_000_000)).unwrap_or(i64::MIN)
}
