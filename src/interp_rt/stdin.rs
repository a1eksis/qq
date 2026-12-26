use std::fs::File;
use std::io::{ErrorKind, Read};

pub(crate) fn read_stdin(input: &mut Option<File>, buf: &mut [u8]) -> u64 {
    if buf.is_empty() { return 0; }
    // An unbuffered duplicate leaves unread bytes available to a child that inherits stdin.
    if input.is_none() { *input = open_stdin(); }
    let Some(file) = input else { return u64::MAX; };
    loop {
        match file.read(buf) {
            Ok(n) => return n as u64,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            #[cfg(windows)]
            Err(e) if e.kind() == ErrorKind::BrokenPipe => return 0,
            Err(_) => return u64::MAX,
        }
    }
}

#[cfg(unix)]
fn open_stdin() -> Option<File> {
    use std::os::fd::AsFd;
    std::io::stdin().as_fd().try_clone_to_owned().ok().map(File::from)
}

#[cfg(windows)]
fn open_stdin() -> Option<File> {
    use std::os::windows::io::{AsHandle, AsRawHandle};
    let stdin = std::io::stdin();
    let handle = stdin.as_handle();
    if handle.as_raw_handle().is_null() { return None; }
    handle.try_clone_to_owned().ok().map(File::from)
}

#[cfg(not(any(unix, windows)))]
fn open_stdin() -> Option<File> { None }
