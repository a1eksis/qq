use crate::interp_rt::{GuestSock, fmt_f64_g15};
use crate::mir::{Inst, Local, MirProgram, RuntimeFn, TRAP_DIV0, TRAP_OOM, Term, eval_bin, eval_un};
use crate::types::FnId;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::ops::Range;
use std::path::Path;
use std::time::Instant;

mod fs_ops;
mod proc_cap;
mod fs_at;

pub const MEM_BASE: u64 = 0x4000_0000;
pub const MEM_SIZE: usize = 16 * 1024 * 1024;
pub const RODATA_OFF: u64 = 0x1000;
const STEP_LIMIT: u64 = 200_000_000;
pub(crate) const MIN_STACK_GAP: u64 = 4096;
const MAX_CALL_DEPTH: u32 = 1024;
pub(crate) const MAX_OUT_BYTES: usize = 4 * 1024 * 1024;
// Allow 64 open files alongside a depth-128 copy with paired roots, directories and leaf files.
pub(crate) const MAX_FDS: usize = 64 + 2 * (128 + 2);
pub(crate) const SOCK_FD_BASE: i64 = 3 + MAX_FDS as i64;
pub(crate) const MAX_SOCKS: usize = 64;
const MAX_SLEEP_NS: u64 = 10_000_000_000;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RunResult {
    pub value: u64,
    pub err_tag: u32,
    pub stdout: String,
    pub stderr: String,
    pub trapped: Option<u32>,
    pub steps: u64,
}

impl RunResult {
    /// Compare observable execution semantics across backends (ignoring interpreter step count).
    pub fn matches(&self, other: &RunResult) -> bool {
        self.trapped == other.trapped
            && self.stdout == other.stdout
            && self.stderr == other.stderr
            && self.err_tag == other.err_tag
            && self.value == other.value
    }
}

pub fn run(prog: &MirProgram, entry: FnId) -> RunResult {
    run_opts(prog, entry, &[], false)
}

pub fn run_opts(prog: &MirProgram, entry: FnId, args: &[String], allow_os: bool) -> RunResult {
    let (mut res, streams) = run_bytes(prog, entry, args, allow_os, false);
    // Convert only after all writes. A code point may span more than one write.
    [res.stdout, res.stderr] = streams.map(|v| String::from_utf8(v)
        .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()));
    res
}

pub(crate) fn run_cli(prog: &MirProgram, entry: FnId, args: &[String]) -> RunResult {
    run_bytes(prog, entry, args, true, true).0
}

fn run_bytes(prog: &MirProgram, entry: FnId, args: &[String], allow_os: bool, stream: bool) -> (RunResult, [Vec<u8>; 2]) {
    let mut vm = match Vm::new(prog, args, allow_os) {
        Ok(vm) => vm,
        Err(code) => return (RunResult { trapped: Some(code), ..Default::default() }, Default::default()),
    };
    vm.stream = stream;
    if let Some(init) = prog.init_fn
        && vm.exec_fn(init.0 as usize, &[]).is_none()
    {
        return (vm.res, vm.streams);
    }
    let entry = entry.0 as usize;
    if let Some((v, e)) = vm.exec_fn(entry, &[]) {
        // Only ordinary returns depend on the signature. exit(n) already set the status.
        vm.res.value = if prog.fns[entry].returns_val { v } else { 0 };
        vm.res.err_tag = e;
    }
    (vm.res, vm.streams)
}

pub(crate) struct Vm<'a> {
    prog: &'a MirProgram,
    pub(crate) mem: Vec<u8>,
    ro_end: usize,
    globals_base: u64,
    argv: Vec<(u64, u64)>,
    pub(crate) heap_base: usize,
    pub(crate) heap_end: u64,
    pub(crate) heap_live: Vec<u8>,
    pub(crate) sp: u64,
    allow_os: bool,
    pub(crate) live: HashMap<u64, (usize, usize)>,
    pub(crate) free_list: Vec<(u64, usize)>,
    pub(crate) files: HashMap<i64, File>,
    pub(crate) socks: HashMap<i64, GuestSock>,
    next_sync: u64,
    start: Instant,
    pub(crate) res: RunResult,
    streams: [Vec<u8>; 2],
    stream: bool,
    stdin: Option<File>,
}

struct Frame {
    fn_idx: usize,
    prev_sp: u64,
    fp: u64,
    bb: usize,
    ip: usize,
    regs: Vec<u64>,
    ret_dst: Option<Local>,
    ret_err: Option<Local>,
}

enum StepAct { Next, Call { fn_idx: usize, args: Vec<u64>, dst: Option<Local>, err: Option<Local>, ret_val: bool } }

impl<'a> Vm<'a> {
    fn new(prog: &'a MirProgram, args: &[String], allow_os: bool) -> Result<Self, u32> {
        let ro_start = RODATA_OFF as usize;
        let data_end = ro_start.checked_add(prog.rodata.len()).ok_or(TRAP_OOM)?;
        let mut cur = data_end.checked_next_multiple_of(8).ok_or(TRAP_OOM)?;
        let argv_bytes = args.iter().try_fold(0usize, |acc, s| acc.checked_add(s.len())?.checked_add(1)).ok_or(TRAP_OOM)?;
        let ro_end = cur.checked_add(argv_bytes).ok_or(TRAP_OOM)?;
        let globals_off = ro_end.checked_next_multiple_of(16).ok_or(TRAP_OOM)?;
        let globals_end = globals_off.checked_add(prog.globals_size as usize).ok_or(TRAP_OOM)?;
        let heap_off = globals_end.checked_next_multiple_of(4096).ok_or(TRAP_OOM)?;
        let sp = MEM_BASE + MEM_SIZE as u64 - 16;
        let heap_end = MEM_BASE + heap_off as u64;
        if heap_end >= sp.saturating_sub(MIN_STACK_GAP) { return Err(TRAP_OOM); }
        let mut mem = vec![0u8; MEM_SIZE];
        mem[ro_start..data_end].copy_from_slice(&prog.rodata);
        let mut argv = Vec::with_capacity(args.len());
        for s in args {
            let bytes = s.as_bytes();
            mem[cur..cur + bytes.len()].copy_from_slice(bytes);
            argv.push((MEM_BASE + cur as u64, bytes.len() as u64));
            cur += bytes.len() + 1; // leave trailing NUL
        }
        Ok(Self {
            prog, mem, ro_end, globals_base: MEM_BASE + globals_off as u64, argv,
            heap_base: heap_off, heap_end, heap_live: Vec::new(), sp,
            allow_os, live: HashMap::new(), free_list: Vec::new(), files: HashMap::new(),
            socks: HashMap::new(), next_sync: 1, start: Instant::now(), res: RunResult::default(),
            streams: Default::default(), stream: false, stdin: None,
        })
    }

    pub(crate) fn trap<T>(&mut self, code: u32) -> Option<T> { self.res.trapped = Some(code); None }

    #[inline]
    pub(crate) fn check_write(&mut self, off: usize, len: usize) -> Option<()> {
        if len > 0 && off < self.ro_end { self.trap(0x20) } else { Some(()) }
    }

    #[inline]
    fn require_os(&mut self) -> Option<()> { if self.allow_os { Some(()) } else { self.trap(0x24) } }

    pub(crate) fn tr<T>(&mut self, opt: Option<T>, code: u32) -> Option<T> { opt.or_else(|| self.trap(code)) }

    pub(crate) fn charge(&mut self, n: u64) -> Option<()> {
        self.res.steps = self.res.steps.saturating_add(n);
        if self.res.steps > STEP_LIMIT { self.trap(0xff) } else { Some(()) }
    }

    #[inline] fn step(&mut self) -> Option<()> { self.charge(1) }

    pub(crate) fn slice_range(&mut self, ptr: u64, len: u64) -> Option<Range<usize>> {
        let n = self.tr(usize::try_from(len).ok(), 0x20)?;
        if n == 0 { return Some(0..0); }
        let off = self.tr(addr_to_off(ptr, n), 0x20)?;
        self.check_live(off, n)?;
        Some(off..off + n)
    }

    pub(crate) fn read_string(&mut self, ptr: u64, len: u64) -> Option<String> {
        let r = self.slice_range(ptr, len)?;
        Some(String::from_utf8_lossy(&self.mem[r]).into_owned())
    }

    pub(crate) fn push_out(&mut self, is_err: bool, data: impl AsRef<[u8]>, nl: bool) -> Option<()> {
        let wrote = crate::interp_rt::append(&mut self.streams, self.stream, is_err, data.as_ref(), nl, false);
        self.tr(wrote, 0x22).map(|_| ())
    }

    fn write_out(&mut self, is_err: bool, ptr: u64, len: u64, nl: bool) -> Option<u64> {
        let r = self.slice_range(ptr, len)?;
        let wrote = crate::interp_rt::append(&mut self.streams, self.stream, is_err, &self.mem[r], nl, !nl);
        self.tr(wrote, 0x22)
    }

    pub(crate) fn read_u64_at(&self, off: usize) -> u64 {
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&self.mem[off..off + 8]);
        u64::from_le_bytes(buf)
    }

    pub(crate) fn write_u64_opt(&mut self, addr: u64, val: u64) -> Option<()> {
        if addr != 0 {
            let off = self.tr(addr_to_off(addr, 8), 0x20)?;
            self.check_live(off, 8)?;
            self.check_write(off, 8)?;
            self.mem[off..off + 8].copy_from_slice(&val.to_le_bytes());
        }
        Some(())
    }

    fn push_frame(&mut self, stack: &mut Vec<Frame>, fn_idx: usize, args: &[u64], ret_dst: Option<Local>, ret_err: Option<Local>) -> Option<()> {
        if stack.len() as u32 >= MAX_CALL_DEPTH { return self.trap(0x21); }
        let Some(f) = self.prog.fns.get(fn_idx) else { return self.trap(0x23) };
        let prev_sp = self.sp;
        let fp = self.tr(prev_sp.checked_sub(u64::from(f.frame_size)), 0x22)?;
        if fp < self.heap_end { return self.trap(0x22); }
        self.sp = fp;
        let mut regs = vec![0u64; f.locals as usize];
        for (p, &v) in f.params.iter().zip(args.iter()) { regs[p.0 as usize] = v; }
        stack.push(Frame { fn_idx, prev_sp, fp, bb: 0, ip: 0, regs, ret_dst, ret_err });
        Some(())
    }

    fn exec_fn(&mut self, fn_idx: usize, args: &[u64]) -> Option<(u64, u32)> {
        let mut stack = Vec::new();
        self.push_frame(&mut stack, fn_idx, args, None, None)?;
        loop {
            let (fi, bb_idx, ip, fp) = { let fr = stack.last().unwrap(); (fr.fn_idx, fr.bb, fr.ip, fr.fp) };
            let bb = &self.prog.fns[fi].blocks[bb_idx];
            if ip < bb.insts.len() {
                self.step()?;
                let inst = &bb.insts[ip];
                stack.last_mut().unwrap().ip = ip + 1;
                match self.exec_inst(inst, fp, &mut stack.last_mut().unwrap().regs)? {
                    StepAct::Next => {}
                    StepAct::Call { fn_idx: cf, args: av, dst, err, ret_val } => {
                        if let Some(f) = self.prog.fns.get(cf)
                            && crate::backend::c11::is_capture_proc(f)
                        {
                            let v = self.rt_capture_proc(&av)?;
                            if ret_val
                                && let Some(d) = dst
                            {
                                stack.last_mut().unwrap().regs[d.0 as usize] = v;
                            }
                            continue;
                        }
                        self.push_frame(&mut stack, cf, &av, ret_val.then_some(dst).flatten(), err)?;
                    }
                }
                continue;
            }
            self.step()?;
            match bb.term {
                Term::Jump(t) => { let fr = stack.last_mut().unwrap(); fr.bb = t.0 as usize; fr.ip = 0; }
                Term::Branch { cond, then_bb, else_bb } => {
                    let fr = stack.last_mut().unwrap();
                    fr.bb = (if fr.regs[cond.0 as usize] != 0 { then_bb.0 } else { else_bb.0 }) as usize;
                    fr.ip = 0;
                }
                Term::Return { val, err } => {
                    let fr = stack.pop().unwrap();
                    self.sp = fr.prev_sp;
                    let rv = val.map_or(0, |v| fr.regs[v.0 as usize]);
                    let re = err.map_or(0, |e| fr.regs[e.0 as usize] as u32);
                    let Some(caller) = stack.last_mut() else { return Some((rv, re)) };
                    if let Some(d) = fr.ret_dst { caller.regs[d.0 as usize] = rv; }
                    if let Some(e) = fr.ret_err { caller.regs[e.0 as usize] = u64::from(re); }
                }
                Term::Unreachable => return self.trap(0xfd),
            }
        }
    }

    fn exec_inst(&mut self, inst: &Inst, fp: u64, regs: &mut [u64]) -> Option<StepAct> {
        match inst {
            Inst::Const(d, v) => regs[d.0 as usize] = *v,
            Inst::Copy(d, a) => regs[d.0 as usize] = regs[a.0 as usize],
            Inst::GlobalAddr(d, off) => regs[d.0 as usize] = MEM_BASE + RODATA_OFF + u64::from(*off),
            Inst::GlobalDataAddr(d, off) => regs[d.0 as usize] = self.globals_base + u64::from(*off),
            Inst::StackAddr(d, off) => regs[d.0 as usize] = fp + u64::from(*off),
            Inst::FnAddr(d, fid) => regs[d.0 as usize] = u64::from(fid.0) + 1,
            Inst::Bin { dst, op, a, b } => {
                regs[dst.0 as usize] = self.tr(eval_bin(*op, regs[a.0 as usize], regs[b.0 as usize]), TRAP_DIV0)?;
            }
            Inst::Un { dst, op, a } => regs[dst.0 as usize] = eval_un(*op, regs[a.0 as usize]),
            Inst::Load { dst, addr, bytes, .. } => {
                let n = usize::from(*bytes);
                let off = self.tr(addr_to_off(regs[addr.0 as usize], n), 0x20)?;
                self.check_live(off, n)?;
                regs[dst.0 as usize] = match bytes {
                    1 => u64::from(self.mem[off]),
                    2 => u64::from(u16::from_le_bytes([self.mem[off], self.mem[off + 1]])),
                    4 => u64::from(u32::from_le_bytes([
                        self.mem[off], self.mem[off + 1], self.mem[off + 2], self.mem[off + 3],
                    ])),
                    8 => self.read_u64_at(off),
                    _ => return self.trap(0x21),
                };
            }
            Inst::Store { addr, val, bytes, .. } => {
                let n = usize::from(*bytes);
                let off = self.tr(addr_to_off(regs[addr.0 as usize], n), 0x20)?;
                self.check_live(off, n)?;
                self.check_write(off, n)?;
                let v = regs[val.0 as usize];
                match bytes {
                    1 => self.mem[off] = v as u8,
                    2 => self.mem[off..off + 2].copy_from_slice(&(v as u16).to_le_bytes()),
                    4 => self.mem[off..off + 4].copy_from_slice(&(v as u32).to_le_bytes()),
                    8 => self.mem[off..off + 8].copy_from_slice(&v.to_le_bytes()),
                    _ => return self.trap(0x21),
                }
            }
            Inst::MemCopy { dst, src, len } => {
                let n = regs[len.0 as usize];
                self.charge(1 + (n >> 6))?;
                let d = self.slice_range(regs[dst.0 as usize], n)?;
                self.check_write(d.start, d.len())?;
                let s = self.slice_range(regs[src.0 as usize], n)?;
                if !s.is_empty() {
                    self.mem.copy_within(s, d.start);
                }
            }
            Inst::MemZero { dst, len } => {
                let n = regs[len.0 as usize];
                self.charge(1 + (n >> 6))?;
                let d = self.slice_range(regs[dst.0 as usize], n)?;
                self.check_write(d.start, d.len())?;
                if !d.is_empty() {
                    self.mem[d].fill(0);
                }
            }
            Inst::Call { dst, err, func, args } => {
                let av: Vec<u64> = args.iter().map(|a| regs[a.0 as usize]).collect();
                return Some(StepAct::Call { fn_idx: func.0 as usize, args: av, dst: *dst, err: *err, ret_val: self.prog.fns[func.0 as usize].returns_val });
            }
            Inst::CallIndirect { dst, callee, sig, args } => {
                let raw = regs[callee.0 as usize];
                if raw == 0 { return self.trap(0x23); }
                let cid = self.tr(usize::try_from(raw - 1).ok(), 0x23)?;
                let Some(cf) = self.prog.fns.get(cid) else { return self.trap(0x23) };
                if cf.fallible || cf.params.len() != args.len() || cf.params.len() != sig.params as usize
                    || cf.returns_val != sig.returns_val || cf.has_sret != sig.has_sret || (sig.has_sret && cf.sret_size != sig.sret_size)
                    || self.prog.addr_taken_fns.binary_search_by_key(&(cid as u32), |f| f.0).is_err()
                {
                    return self.trap(0x23);
                }
                let av: Vec<u64> = args.iter().map(|a| regs[a.0 as usize]).collect();
                return Some(StepAct::Call { fn_idx: cid, args: av, dst: *dst, err: None, ret_val: sig.returns_val });
            }
            Inst::ExternCall { .. } => return self.trap(0x30),
            Inst::Runtime { dst, func, args } => {
                let av: Vec<u64> = args.iter().map(|a| regs[a.0 as usize]).collect();
                let rv = self.call_runtime(*func, &av)?;
                if func.returns_val() && let Some(d) = dst {
                    regs[d.0 as usize] = rv;
                }
            }
            Inst::Site { .. } => {}
            Inst::Trap { code } => return self.trap(*code),
        }
        Some(StepAct::Next)
    }

    fn path_op(&mut self, ptr: u64, len: u64, f: fn(&Path) -> bool) -> Option<u64> {
        let p = self.read_string(ptr, len)?;
        Some(ok_i64(f(Path::new(&p))))
    }

    fn call_runtime(&mut self, func: RuntimeFn, a: &[u64]) -> Option<u64> {
        use RuntimeFn::*;
        let arg = |i: usize| a.get(i).copied().unwrap_or(0);
        match func {
            Alloc => { let sz = self.tr(usize::try_from(arg(0)).ok(), TRAP_OOM)?; self.alloc_usize(sz) }
            Realloc => self.realloc_u64(arg(0), arg(1)),
            Free => { self.free(arg(0))?; Some(0) }
            WriteFd => match arg(0) as i64 {
                1 => self.write_out(false, arg(1), arg(2), false),
                2 => self.write_out(true, arg(1), arg(2), false),
                fd => {
                    self.require_os()?;
                    let r = self.slice_range(arg(1), arg(2))?;
                    if fd >= SOCK_FD_BASE { return Some(self.rt_sock_write(fd, r)); }
                    Some(self.files.get_mut(&fd).and_then(|f| f.write(&self.mem[r]).ok()).map_or(u64::MAX, |k| k as u64))
                }
            },
            ReadFd => {
                self.require_os()?;
                let (fd, r) = (arg(0) as i64, self.slice_range(arg(1), arg(2))?);
                if fd < 3 && !(fd == 0 && self.stream) { return Some(u64::MAX); }
                self.check_write(r.start, r.len())?;
                if fd == 0 { return Some(crate::interp_rt::read_stdin(&mut self.stdin, &mut self.mem[r])); }
                if fd >= SOCK_FD_BASE { return Some(self.rt_sock_read(fd, r)); }
                Some(self.files.get_mut(&fd).and_then(|f| f.read(&mut self.mem[r]).ok()).map_or(u64::MAX, |k| k as u64))
            }
            OpenFd => { self.require_os()?; self.rt_open_fd(arg(0), arg(1), arg(2), arg(3)) }
            CloseFd => {
                self.require_os()?;
                let fd = arg(0) as i64;
                Some(ok_i64(if fd >= SOCK_FD_BASE { self.socks.remove(&fd).is_some() } else { self.files.remove(&fd).is_some() }))
            }
            FileSize => { self.require_os()?; Some(self.files.get(&(arg(0) as i64)).and_then(|f| f.metadata().ok()).filter(|m| m.is_file()).map_or(u64::MAX, |m| m.len())) }
            TruncateFd | FileSync | SeekFd | PreadFd | PwriteFd | Stat => {
                self.require_os()?;
                self.rt_fs(func, a)
            }
            FileExists => { self.require_os()?; Some(u64::from(Path::new(&self.read_string(arg(0), arg(1))?).exists())) }
            RemoveFile => { self.require_os()?; self.path_op(arg(0), arg(1), |p| fs::remove_file(p).is_ok()) }
            Mkdir => {
                self.require_os()?;
                self.path_op(arg(0), arg(1), |p| {
                    let mut db = fs::DirBuilder::new();
                    db.recursive(true);
                    #[cfg(unix)]
                    std::os::unix::fs::DirBuilderExt::mode(&mut db, 0o700);
                    db.create(p).is_ok()
                })
            }
            ChmodExec => { self.require_os()?; self.path_op(arg(0), arg(1), proc_cap::chmod_exec_no_follow) }
            PathKind => { self.require_os()?; self.rt_path_kind(arg(0), arg(1)) }
            ReadDir => { self.require_os()?; self.rt_read_dir(arg(0), arg(1), arg(2), arg(3)) }
            FsAt => { self.require_os()?; self.rt_fs_at(a) }
            Rename => { self.require_os()?; self.rt_rename(arg(0), arg(1), arg(2), arg(3)) }
            RemoveDir => { self.require_os()?; self.path_op(arg(0), arg(1), |p| fs::remove_dir(p).is_ok()) }
            RealPath => { self.require_os()?; self.rt_real_path(arg(0), arg(1), arg(2)) }
            GetPid => { self.require_os()?; Some(u64::from(std::process::id())) }
            ArgsLen => Some(self.argv.len() as u64),
            ArgPtr => Some(usize::try_from(arg(0)).ok().and_then(|i| self.argv.get(i)).map_or(0, |x| x.0)),
            ArgLen => Some(usize::try_from(arg(0)).ok().and_then(|i| self.argv.get(i)).map_or(0, |x| x.1)),
            RunProc => { self.require_os()?; self.rt_run_proc(arg(0), arg(1), arg(2)) }
            Getenv => { self.require_os()?; self.rt_getenv(arg(0), arg(1), arg(2)) }
            ClockNs => { self.require_os()?; Some(self.start.elapsed().as_nanos() as u64) }
            UnixMs => { self.require_os()?; Some(crate::interp_rt::unix_ms() as u64) }
            SignalInstall => { self.require_os()?; Some(1) }
            SignalTake => { self.require_os()?; Some(0) }
            Exit => { self.res.value = arg(0); self.res.err_tag = 0; None }
            PrintStr => self.write_out(false, arg(0), arg(1), true).map(|_| 0),
            EprintStr => self.write_out(true, arg(0), arg(1), true).map(|_| 0),
            PrintU => { self.push_out(false, arg(0).to_string(), true)?; Some(0) }
            PrintI => { self.push_out(false, (arg(0) as i64).to_string(), true)?; Some(0) }
            PrintF => { self.push_out(false, fmt_f64_g15(f64::from_bits(arg(0))), true)?; Some(0) }
            AtomicLoad | AtomicStore | AtomicAdd | AtomicSub | AtomicXchg | AtomicCas => self.rt_atomic(func, arg(0), arg(1), arg(2)),
            MutexNew | CondNew => { let h = self.next_sync; self.next_sync += 1; Some(h) }
            MutexFree | MutexLock | MutexUnlock | CondFree | CondSignal | CondBroadcast => Some(0),
            CpuCount => { self.require_os()?; Some(std::thread::available_parallelism().map_or(1, |n| n.get() as u64)) }
            SleepNs => { self.require_os()?; if arg(0) > MAX_SLEEP_NS { return self.trap(0x22); } std::thread::sleep(std::time::Duration::from_nanos(arg(0))); Some(0) }
            Crc32U8 => Some(crate::interp_rt::rt_crc32(arg(0), arg(1), 8)),
            Crc32U32 => Some(crate::interp_rt::rt_crc32(arg(0), arg(1), 32)),
            Crc32U64 => Some(crate::interp_rt::rt_crc32(arg(0), arg(1), 64)),
            Popcnt => Some(u64::from(arg(0).count_ones())),
            Clz => Some(u64::from(arg(0).leading_zeros())),
            Ctz => Some(u64::from(arg(0).trailing_zeros())),
            Bswap32 => Some(u64::from((arg(0) as u32).swap_bytes())),
            Bswap64 => Some(arg(0).swap_bytes()),
            Umulh => Some(((u128::from(arg(0)) * u128::from(arg(1))) >> 64) as u64),
            SysRandom => { self.require_os()?; self.rt_sys_random(arg(0), arg(1)) }
            ClockMs => { self.require_os()?; Some(crate::interp_rt::clock_ms(arg(0) != 0) as u64) }
            HashSeed => { self.require_os()?; crate::sha256::process_hash_seed().or_else(|| self.trap(0x22)) }
            Sha256Block => self.rt_sha256_block(arg(0), arg(1)),
            TcpListen => { self.require_os()?; self.rt_tcp_listen(arg(0), arg(1), arg(2)) }
            TcpLocalPort => { self.require_os()?; Some(self.rt_tcp_local_port(arg(0) as i64)) }
            TcpAccept => { self.require_os()?; self.rt_tcp_accept(arg(0) as i64) }
            TcpConnect => { self.require_os()?; self.rt_tcp_connect(arg(0), arg(1), arg(2), arg(4)) }
            FdSetNonblock => { self.require_os()?; Some(self.rt_fd_set_nonblock(arg(0) as i64, arg(1))) }
            Reactor => { self.require_os()?; Some(u64::MAX - 2) }
            PollFds => { self.require_os()?; self.rt_poll_fds(arg(0), arg(1), arg(2), arg(3), arg(4)) }
            AsmU32 | ThreadSpawn | ThreadJoin | CondWait | CondWaitTimeout => self.trap(0x1f),
        }
    }

    fn rt_atomic(&mut self, func: RuntimeFn, ptr: u64, v1: u64, v2: u64) -> Option<u64> {
        let off = self.tr(addr_to_off(ptr, 8), 0x20)?;
        self.check_live(off, 8)?;
        let cur = self.read_u64_at(off);
        let (ret, next) = match func {
            RuntimeFn::AtomicLoad => return Some(cur),
            RuntimeFn::AtomicStore => (0, v1),
            RuntimeFn::AtomicAdd => (cur, cur.wrapping_add(v1)),
            RuntimeFn::AtomicSub => (cur, cur.wrapping_sub(v1)),
            RuntimeFn::AtomicXchg => (cur, v1),
            RuntimeFn::AtomicCas => (cur, if cur == v1 { v2 } else { cur }),
            _ => unreachable!(),
        };
        self.check_write(off, 8)?;
        self.mem[off..off + 8].copy_from_slice(&next.to_le_bytes());
        Some(ret)
    }
}

pub(crate) fn ok_i64(ok: bool) -> u64 {
    if ok { 0 } else { u64::MAX }
}

pub(crate) fn addr_to_off(addr: u64, len: usize) -> Option<usize> {
    let rel = usize::try_from(addr.checked_sub(MEM_BASE)?).ok()?;
    let end = rel.checked_add(len)?;
    (rel >= RODATA_OFF as usize && end <= MEM_SIZE).then_some(rel)
}
