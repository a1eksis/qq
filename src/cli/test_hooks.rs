//! Bind trusted filesystem and clock adapters after ordinary checking.
use crate::ast::Expr;
use crate::check::{Builtin, Checked, ExprRes, FnSig};
use crate::mir::RuntimeFn as Rt;
use crate::span::{DiagBag, SourceMap};
use crate::types::FnId;
use std::collections::HashMap;

fn sdk(c: &Checked, sm: &SourceMap, file: &str) -> Option<usize> {
    c.program.modules.iter().position(|m| m.is_std &&
        sm.get(m.file).path.as_deref().is_some_and(|p| p.ends_with(file)))
}

fn guard(f: &FnSig, module: usize) -> bool {
    f.module == module && f.recv.is_none() && f.recv_enum.is_none() && !f.is_test
        && matches!(f.name.as_str(), "fs_guard" | "clock_guard")
}

pub(super) fn check(c: &Checked, sm: &SourceMap, diags: &mut DiagBag) {
    if diags.has_errors() { return; }
    let Some(m) = sdk(c, sm, "mock.qq") else { return };
    let mut refs: Vec<_> = c.fns.iter().filter(|f| guard(f, m)).map(|f| (f.id, None)).collect();
    if refs.is_empty() { return; }
    c.production_refs(&mut refs);
    for (_, span) in refs {
        if let Some(span) = span {
            diags.error("E105", span, "mock guards are only available to tests and their private helpers");
        }
    }
}

fn builtin_target(b: Builtin, callee: &Expr, arity: usize) -> Option<&'static str> {
    Some(match b {
        Builtin::ReadDir if arity == 2 => "_raw_read_dir_fd",
        Builtin::ReadDir if arity == 1 => "_raw_read_dir",
        Builtin::RealPath => "_raw_real_path",
        Builtin::Rt(rt) => match rt {
            Rt::ClockNs => "_clock_ns",
            Rt::UnixMs => "_sys_unix_ms",
            Rt::SleepNs => "_sleep_ns",
            Rt::OpenFd => "fd_open",
            Rt::CloseFd => "fd_close",
            Rt::ReadFd => "_raw_read_fd",
            Rt::WriteFd => "_raw_write_fd",
            Rt::PreadFd => "_raw_pread_fd",
            Rt::PwriteFd => "_raw_pwrite_fd",
            Rt::FileSize => "fd_size",
            Rt::FileSync => "fd_sync",
            Rt::SeekFd => "fd_seek",
            Rt::TruncateFd => "fd_truncate",
            Rt::PathKind => "_raw_get_path_kind",
            Rt::FileExists => "_raw_get_exists",
            Rt::RemoveFile => "_raw_remove",
            Rt::Mkdir => "_raw_mkdir",
            Rt::Rename => "_raw_rename",
            Rt::RemoveDir => "_raw_rmdir",
            Rt::ChmodExec => "_raw_chmod",
            Rt::FsAt => "_raw_fs_at",
            Rt::Stat if matches!(callee, Expr::Ident(name) if name == "file_stat") => "_raw_stat_fd",
            Rt::Stat => "_raw_stat_path",
            _ => return None,
        },
        _ => return None,
    })
}

pub(super) fn install(c: &mut Checked, sm: &SourceMap, filter: &str) -> Option<FnId> {
    let m = sdk(c, sm, "mock.qq")?;
    let h = sdk(c, sm, "_mock_hooks.qq")?;
    let live = c.test_fns(filter);
    if !c.fns.iter().any(|f| live[f.id.0 as usize] && guard(f, m)) { return None; }
    let adapters: HashMap<_, _> = c.fns.iter().filter(|f| f.module == h && f.recv.is_none()
        && f.recv_enum.is_none() && !f.is_test).map(|f| (f.name.as_str(), f.id)).collect();
    let thread = *adapters.get("_thread")?;
    let (ready, yes) = (*adapters.get("_ready")?, *adapters.get("_yes")?);
    let arena = &c.program.arena;
    for (&id, result) in &mut c.expr_res {
        let (expr, span) = arena.get_expr(id);
        if span.file == c.program.modules[h].file {
            // Adapters call the original SDK operations when no guard is active.
            if matches!(result, ExprRes::Fn(fid) if *fid == ready) { *result = ExprRes::Fn(yes); }
            continue;
        }
        if let ExprRes::Builtin(b) = result
            && let Expr::Call { callee, args, .. } = expr
            && let Some(target) = builtin_target(*b, arena.get_expr(*callee).0, args.len())
            && let Some(&fid) = adapters.get(target)
        {
            *result = ExprRes::Fn(fid);
        }
    }
    Some(thread)
}
