#[cfg(any(
    all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "riscv64",
            target_arch = "riscv32",
        ),
    ),
    target_vendor = "apple",
))]
mod imp {
    use std::ffi::{CString, c_char, c_int, c_uint};
    use std::fs::{File, OpenOptions};
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::{Path, PathBuf};

    #[cfg(target_vendor = "apple")]
    const O_RDONLY: c_int = 0;
    const O_WRONLY: c_int = 1;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    const O_CREAT: c_int = 0o100;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const O_EXCL: c_int = 0o200;
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "aarch64", target_arch = "arm"),
    ))]
    const O_DIRECTORY: c_int = 0o40000;
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "aarch64", target_arch = "arm"),
    ))]
    const O_NOFOLLOW: c_int = 0o100000;
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(target_arch = "aarch64", target_arch = "arm")),
    ))]
    const O_DIRECTORY: c_int = 0o200000;
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(target_arch = "aarch64", target_arch = "arm")),
    ))]
    const O_NOFOLLOW: c_int = 0o400000;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const O_CLOEXEC: c_int = 0o2000000;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const O_PATH: c_int = 0o10000000;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const DIR_FLAGS: c_int = O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const INSPECT_FLAGS: c_int = O_PATH | O_NOFOLLOW | O_CLOEXEC;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const ELOOP: c_int = 40;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    type Mode = c_uint;

    #[cfg(target_vendor = "apple")]
    const O_CREAT: c_int = 0x0200;
    #[cfg(target_vendor = "apple")]
    const O_EXCL: c_int = 0x0800;
    #[cfg(target_vendor = "apple")]
    const O_DIRECTORY: c_int = 0x0010_0000;
    #[cfg(target_vendor = "apple")]
    const O_NOFOLLOW: c_int = 0x0100;
    #[cfg(target_vendor = "apple")]
    const O_CLOEXEC: c_int = 0x0100_0000;
    #[cfg(target_vendor = "apple")]
    const DIR_FLAGS: c_int = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
    #[cfg(target_vendor = "apple")]
    const INSPECT_FLAGS: c_int = 0x8000 | O_NOFOLLOW | O_CLOEXEC; // O_EVTONLY
    #[cfg(target_vendor = "apple")]
    const ELOOP: c_int = 62;
    #[cfg(target_vendor = "apple")]
    type Mode = u16;

    unsafe extern "C" {
        #[link_name = "openat"]
        fn c_openat(dir: c_int, path: *const c_char, flags: c_int, ...) -> c_int;
        #[link_name = "mkdirat"]
        fn c_mkdirat(dir: c_int, path: *const c_char, mode: Mode) -> c_int;
        fn geteuid() -> c_uint;
        fn renameat(src: c_int, from: *const c_char, dst: c_int, to: *const c_char) -> c_int;
        fn unlinkat(dir: c_int, name: *const c_char, flags: c_int) -> c_int;
    }

    pub(crate) struct Root(File);
    pub(crate) struct Dir(File);

    fn c_name(name: &str) -> io::Result<CString> {
        CString::new(name).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in file name"))
    }

    fn open_at(dir: &File, name: &str, flags: c_int, mode: c_uint) -> io::Result<File> {
        let name = c_name(name)?;
        // SAFETY: name is NUL-terminated, dir is live for the call, and a mode is supplied for O_CREAT.
        let fd = unsafe { c_openat(dir.as_raw_fd(), name.as_ptr(), flags, mode) };
        if fd < 0 {
            Err(io::Error::last_os_error())
        } else {
            // SAFETY: openat returned a new owned descriptor.
            Ok(unsafe { File::from_raw_fd(fd) })
        }
    }

    fn normalize_root_target(path: &Path) -> PathBuf {
        let bytes = path.as_os_str().as_bytes();
        let mut end = bytes.len();
        loop {
            while end > 1 && bytes[end - 1] == b'/' {
                end -= 1;
            }
            if end >= 2 && bytes[end - 2] == b'/' && bytes[end - 1] == b'.' {
                end = if end == 2 { 1 } else { end - 2 };
                continue;
            }
            break;
        }
        PathBuf::from(std::ffi::OsStr::from_bytes(&bytes[..end]))
    }

    impl Root {
        pub(crate) fn open(path: &Path) -> io::Result<Self> {
            // Strip trailing slashes and `/.` so O_NOFOLLOW rejects a symlinked root
            // directory instead of letting the kernel resolve `link/` or `link/.`.
            let target = normalize_root_target(path);
            let mut opts = OpenOptions::new();
            opts.read(true).custom_flags(DIR_FLAGS);
            let dir = opts.open(&target)?;
            if !dir.metadata()?.is_dir() {
                return Err(io::Error::new(io::ErrorKind::NotADirectory, "project root is not a directory"));
            }
            Ok(Self(dir))
        }

        pub(crate) fn entry_exists(&self, name: &str) -> io::Result<bool> {
            match open_at(&self.0, name, INSPECT_FLAGS, 0) {
                Ok(_) => Ok(true),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
                Err(e) if e.raw_os_error() == Some(ELOOP) => Ok(true),
                Err(e) => Err(e),
            }
        }

        pub(crate) fn open_or_create_dir(&self, name: &str) -> io::Result<Dir> {
            self.ensure_dir(name, 0o777)
        }

        fn ensure_dir(&self, name: &str, mode: Mode) -> io::Result<Dir> {
            let open = || open_at(&self.0, name, DIR_FLAGS, 0);
            match open() {
                Ok(dir) => Ok(Dir(dir)),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    let name = c_name(name)?;
                    // SAFETY: name is NUL-terminated and the root descriptor is live for the call.
                    let rc = unsafe { c_mkdirat(self.0.as_raw_fd(), name.as_ptr(), mode) };
                    if rc < 0 {
                        let e = io::Error::last_os_error();
                        if e.kind() != io::ErrorKind::AlreadyExists { return Err(e); }
                    }
                    open().map(Dir)
                }
                Err(e) => Err(e),
            }
        }

        pub(crate) fn create_file(&self, name: &str) -> io::Result<File> {
            open_at(&self.0, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o666)
        }
    }

    impl Dir {
        // Pin each component before descending. Existing cache directories must
        // be private to this user. Do not chmod a directory supplied by the caller.
        pub(crate) fn cache(path: &Path) -> Option<Self> {
            use std::os::unix::fs::MetadataExt;
            use std::path::Component;
            if !path.is_absolute() || path.parent().is_none() || path.components().any(|c| c == Component::ParentDir) {
                return None;
            }
            let mut root = Root::open(Path::new("/")).ok()?;
            let mut pos = PathBuf::new();
            for part in path.join("v2/qqc").components() {
                pos.push(part);
                if part == Component::RootDir { continue; }
                let Component::Normal(name) = part else { return None };
                let dir = root.ensure_dir(name.to_str()?, 0o700).ok()?;
                if pos.starts_with(path) {
                    let m = dir.0.metadata().ok()?;
                    // SAFETY: geteuid has no arguments or preconditions.
                    if m.uid() != unsafe { geteuid() } || m.mode() & 0o7777 != 0o700 { return None; }
                }
                root = Root(dir.0);
            }
            Some(Self(root.0))
        }

        pub(crate) fn open_entry(&self, name: &str) -> Option<File> {
            let nonblock = if cfg!(target_vendor = "apple") { 4 } else { 0o4000 };
            open_at(&self.0, name, O_NOFOLLOW | O_CLOEXEC | nonblock, 0).ok()
        }

        pub(crate) fn replace(&self, tmp: &str, name: &str, tag: &[u8], data: &[u8]) {
            use std::io::Write;
            let (Ok(from), Ok(to)) = (c_name(tmp), c_name(name)) else { return };
            let flags = O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC;
            let Ok(mut f) = open_at(&self.0, tmp, flags, 0o600) else { return };
            let ok = f.write_all(tag).and_then(|_| f.write_all(data)).is_ok();
            drop(f);
            let dir = self.0.as_raw_fd();
            // SAFETY: both names are live C strings relative to this open directory.
            unsafe {
                if !ok || renameat(dir, from.as_ptr(), dir, to.as_ptr()) != 0 {
                    unlinkat(dir, from.as_ptr(), 0);
                }
            }
        }

        pub(crate) fn regular_file_exists(&self, name: &str) -> io::Result<bool> {
            match open_at(&self.0, name, INSPECT_FLAGS, 0) {
                Ok(file) if file.metadata()?.is_file() => Ok(true),
                Ok(_) => Err(io::Error::new(io::ErrorKind::AlreadyExists, "source path is not a regular file")),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
                Err(e) => Err(e),
            }
        }

        pub(crate) fn create_file(&self, name: &str) -> io::Result<File> {
            open_at(&self.0, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o666)
        }
    }
}

#[cfg(not(any(
    all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "riscv64",
            target_arch = "riscv32",
        ),
    ),
    target_vendor = "apple",
)))]
mod imp {
    use std::fs::{self, File, OpenOptions};
    use std::io;
    use std::path::{Path, PathBuf};

    pub(crate) struct Root(PathBuf);
    pub(crate) struct Dir {
        root: PathBuf,
        path: PathBuf,
    }

    fn checked_dir(root: &Path, path: &Path) -> io::Result<()> {
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() || !meta.is_dir() || !fs::canonicalize(path)?.starts_with(root) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "unsafe linked project directory"));
        }
        Ok(())
    }

    impl Root {
        pub(crate) fn open(path: &Path) -> io::Result<Self> {
            let mut trimmed = path.to_path_buf();
            while trimmed.file_name().is_none() && trimmed.parent().is_some() && trimmed != Path::new("/") {
                if !trimmed.pop() { break; }
            }
            let meta = fs::symlink_metadata(&trimmed)?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "unsafe linked project directory"));
            }
            let canonical = fs::canonicalize(&trimmed)?;
            checked_dir(&canonical, &canonical)?;
            Ok(Self(canonical))
        }

        pub(crate) fn entry_exists(&self, name: &str) -> io::Result<bool> {
            match fs::symlink_metadata(self.0.join(name)) {
                Ok(_) => Ok(true),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
                Err(e) => Err(e),
            }
        }

        pub(crate) fn open_or_create_dir(&self, name: &str) -> io::Result<Dir> {
            let path = self.0.join(name);
            match fs::create_dir(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
            checked_dir(&self.0, &path)?;
            Ok(Dir { root: self.0.clone(), path })
        }

        pub(crate) fn create_file(&self, name: &str) -> io::Result<File> {
            OpenOptions::new().write(true).create_new(true).open(self.0.join(name))
        }
    }

    impl Dir {
        // Cache reuse requires descriptor-relative operations.
        pub(crate) fn cache(_: &Path) -> Option<Self> { None }
        pub(crate) fn open_entry(&self, _: &str) -> Option<File> { None }
        pub(crate) fn replace(&self, _: &str, _: &str, _: &[u8], _: &[u8]) {}

        fn check(&self) -> io::Result<()> {
            checked_dir(&self.root, &self.path)
        }

        pub(crate) fn regular_file_exists(&self, name: &str) -> io::Result<bool> {
            self.check()?;
            match fs::symlink_metadata(self.path.join(name)) {
                Ok(meta) if meta.is_file() => Ok(true),
                Ok(_) => Err(io::Error::new(io::ErrorKind::AlreadyExists, "source path is not a regular file")),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
                Err(e) => Err(e),
            }
        }

        pub(crate) fn create_file(&self, name: &str) -> io::Result<File> {
            self.check()?;
            OpenOptions::new().write(true).create_new(true).open(self.path.join(name))
        }
    }
}

pub(super) use imp::{Dir, Root};
