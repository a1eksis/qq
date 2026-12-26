//! Send and Sync requirements at thread transfer and channel boundaries.
use super::*;
use crate::ast::Decl;
use crate::types::{Effects, FnId, TyId};
use super::super::super::{lambda, safety::thread, safety_util};

fn uses_state(c: &Checked, fid: FnId) -> bool { c.fns[fid.0 as usize].effective_effects().0 & Effects::STATE.0 != 0 }
fn fnptr_state(c: &Checked, ty: TyId) -> bool {
    if c.globals.is_empty() { return false; }
    let Ty::FnPtr { params, ret } = c.types.get(ty) else { return false };
    c.expr_res.values().any(|res| {
        let ExprRes::FnVal(fid) = res else { return false };
        let f = &c.fns[fid.0 as usize];
        uses_state(c, *fid) && !f.fallible && f.errs.is_empty() && f.recv.is_none() && f.ret == *ret
            && f.params.len() == params.len() && f.params.iter().zip(params).all(|((_, t, _), p)| c.types.fn_param_accepts(*t, *p))
    })
}
fn closer(c: &Checked, ty: TyId) -> (bool, bool) {
    let (sid, eid, origin, module, name) = match c.types.get(ty) {
        Ty::Struct(sid) => { let s = &c.types.structs[sid.0 as usize]; (Some(*sid), None, &s.generic_origin, s.module, &s.name) }
        Ty::Enum(eid) => { let e = &c.types.enums[eid.0 as usize]; (None, Some(*eid), &e.generic_origin, e.module, &e.name) }
        _ => return (false, false),
    };
    if let Some(f) = c.fns.iter().find(|f| f.name == "close" && f.params.is_empty() && ((sid.is_some() && f.recv == sid) || (eid.is_some() && f.recv_enum == eid))) {
        return (true, !c.globals.is_empty() && uses_state(c, f.id));
    }
    let (module, name) = origin.as_ref().map_or((module, name.as_str()), |(m, n, _)| (*m, n.as_str()));
    c.program.modules[module].decls.iter().find_map(|d| {
        let Decl::Fn(f) = d else { return None };
        (f.name == "close" && f.params.is_empty() && f.recv.as_deref() == Some(name)).then(|| (true, !c.globals.is_empty() && f.effects.iter().any(|e| e == "state")))
    }).unwrap_or((false, false))
}
fn send_ty(c: &Checked, ty: TyId) -> bool { safety_util::is_send_ty(&c.types, &c.program.modules, ty, &mut Vec::new()) }
fn check_ty(c: &Checked, facts: &Facts, ty: TyId, mode: u8, seen: &mut Vec<(TyId, u8)>) -> Option<u8> {
    if ty == c.types.error || ty.0 == SC_NO || (mode == 0 && !facts.send(ty)) || seen.contains(&(ty, mode)) { return None; }
    seen.push((ty, mode));
    let shared = mode == 3;
    if let Ty::Struct(sid) = *c.types.get(ty)
        && thread::is_interior_mut_struct(&c.types, &c.program.modules, sid)
        && let Some((_, _, args)) = &c.types.structs[sid.0 as usize].generic_origin {
        let elem = args[0];
        if !thread::is_view_free_ty(&c.types, &c.program.modules, elem, &mut Vec::new()) { return Some(DIAG_CELL_VIEW); }
        if thread::is_cell_struct(&c.types, &c.program.modules, sid) {
            return if shared { Some(DIAG_NON_SEND) } else { check_ty(c, facts, elem, mode, seen) };
        }
    }
    if let Some((name, args)) = lambda::send_container_args(&c.types, &c.program.modules, ty) {
        if args.iter().any(|t| !send_ty(c, *t)) { return Some(DIAG_NON_SEND); }
        if shared && !matches!(name, "Shared" | "SharedLock" | "OneShot" | "SyncCell" | "Chan") { return Some(DIAG_NON_SEND); }
        let next = if name == "Shared" { 3 } else if mode == 0 && name == "Chan" { 1 } else { 2 };
        return args.iter().find_map(|t| check_ty(c, facts, *t, next, seen));
    }
    if matches!(c.types.get(ty), Ty::Struct(_)) && let Some((_, _, elem)) = c.vec_buf_elem(ty) { return check_ty(c, facts, elem, mode, seen); }
    if shared && matches!(c.types.get(ty), Ty::Struct(s) if thread::is_no_sync_struct(&c.types, &c.program.modules, *s)) { return Some(DIAG_NON_SEND); }
    let (close, state) = closer(c, ty);
    if (shared && close) || (mode >= 2 && state) { return Some(DIAG_NON_SEND); }
    match c.types.get(ty) {
        Ty::FnPtr { .. } if mode > 0 && fnptr_state(c, ty) => Some(DIAG_NON_SEND),
        Ty::FnPtr { ret, .. } if mode >= 2 => check_ty(c, facts, *ret, 2, seen),
        Ty::Ptr { inner, .. } | Ty::Opt(inner) | Ty::Slice { inner, .. } | Ty::Array { inner, .. } => check_ty(c, facts, *inner, mode, seen),
        Ty::Struct(s) => {
            if mode > 0 && c.types.owned_invoke(*s).is_some_and(|fid| uses_state(c, fid)) { return Some(DIAG_NON_SEND); }
            c.types.structs[s.0 as usize].fields.iter().find_map(|f| check_ty(c, facts, f.ty, mode, seen))
        }
        Ty::Enum(e) => c.types.enums[e.0 as usize].variants.iter().flat_map(|v| &v.fields).find_map(|(_, t, _)| check_ty(c, facts, *t, mode, seen)),
        _ => None,
    }
}
fn par_fn(c: &Checked, facts: &Facts, fid: FnId, call: Option<ExprId>) -> bool {
    let f = &c.fns[fid.0 as usize];
    let module = safety_util::std_short_name(&c.program.modules, f.module);
    let name = f.name.split('$').next().unwrap_or(&f.name);
    let args = call.map(|eid| super::super::args::actual_args(c, eid.0));
    let subst = c.thread_substs.get(&fid);
    if module == Some("sync") {
        if name == "chan" && let Some(subst) = subst {
            return subst.values().any(|t| !send_ty(c, *t) || check_ty(c, facts, *t, 1, &mut Vec::new()).is_some());
        }
        return matches!(name, "send" | "try_send") && args.is_some_and(|mut args| args.any(|a| !send_ty(c, c.ty_of(a.expr))));
    }
    if module != Some("par") || !matches!(name, "go" | "go_void" | "spawn" | "pool_submit" | "pool_spawn" | "for_each" | "map" | "reduce" | "join" | "join2" | "shared" | "shared_lock" | "locked" | "oneshot" | "with" | "with_mut") { return false; }
    let Some(subst) = subst else { return false };
    if subst.iter().any(|(param, ty)| {
        let shared = matches!(name, "shared" | "for_each" | "reduce") || (name == "map" && param == "T");
        !send_ty(c, *ty) || check_ty(c, facts, *ty, if shared { 3 } else { 2 }, &mut Vec::new()).is_some()
            || thread::worker_cleanup_uses_state(&c.types, &c.fns, &c.drops, name, f.recv.is_some(), param, *ty)
    }) { return true; }
    if c.globals.is_empty() || !matches!(name, "go" | "go_void" | "pool_submit" | "for_each" | "map" | "reduce" | "join" | "join2") { return false; }
    if let Some(args) = args {
        args.enumerate().any(|(i, a)| {
            let pi = a.param.unwrap_or(i);
            let Some((_, pt, _)) = f.params.get(pi) else { return false };
            if !matches!(c.types.get(*pt), Ty::FnPtr { .. }) { return false; }
            match c.expr_res.get(&a.expr) { Some(ExprRes::FnVal(fid)) => uses_state(c, *fid), _ => fnptr_state(c, *pt) }
        })
    } else { f.params.iter().any(|(_, t, _)| matches!(c.types.get(*t), Ty::FnPtr { .. }) && fnptr_state(c, *t)) }
}
pub(super) fn diagnose(c: &Checked, facts: &Facts, op: ScfgOp) -> Option<u8> {
    if op.subkind == 2 { return check_ty(c, facts, TyId(op.aux), 0, &mut Vec::new()); }
    if op.aux == SC_NO { return None; }
    let eid = ExprId(op.aux);
    if op.subkind != 1 { return c.expr_ty.get(&eid).is_some_and(|ty| !send_ty(c, *ty)).then_some(DIAG_NON_SEND); }
    match c.program.arena.get_expr(eid).0 {
        Expr::Call { .. } => match super::super::summary::resolved_call(c, eid.0) {
            Some(ExprRes::Fn(fid) | ExprRes::MethodCall { func: fid, .. }) => par_fn(c, facts, *fid, Some(eid)),
            _ => false,
        },
        _ => match c.expr_res.get(&eid) { Some(ExprRes::FnVal(fid)) => par_fn(c, facts, *fid, None), _ => false },
    }.then_some(DIAG_NON_SEND)
}

fn thunk_escapes_param(c: &Checked, sum: &Summary, fid: u32, is_fn: bool) -> bool {
    let par_n = c.fns.get(fid as usize).map_or(0, |f| f.params.len());
    let mask = if is_fn { !1 } else if par_n < 63 { ((1u64 << (par_n + 1)) - 1) & !3 } else { !3 };
    if sum.fns.get(fid as usize).is_some_and(|f| f.glob_p & mask != 0) { return true; }
    if is_fn { return false; }
    let stores = &sum.stores[..sum.indexed_stores];
    let start = stores.partition_point(|e| e.fid < fid);
    let end = stores.partition_point(|e| e.fid <= fid);
    stores[start..end].iter().any(|e| {
        (e.dst_slot == 1 || e.dst_slot as usize > par_n) && e.src_slot >= 2 && e.src_slot as usize <= par_n
    })
}

pub(super) fn shared_lock_callback_escapes(c: &Checked, sum: &Summary, op: ScfgOp) -> bool {
    let Some(fid) = super::super::summary::direct_call_id(c, op.origin_expr) else { return false };
    let f = &c.fns[fid as usize];
    let Some(sid) = f.recv else { return false };
    let name = f.name.split('$').next().unwrap_or(&f.name);
    if !matches!(name, "with" | "with_mut" | "mutate" | "wait_while") { return false; }
    let Some((om, on, _)) = &c.types.structs[sid.0 as usize].generic_origin else { return false };
    if safety_util::std_short_name(&c.program.modules, *om) != Some("par") || on != "SharedLock" { return false; }
    let Some(arg) = super::super::args::actual_args(c, op.origin_expr).next() else { return false };
    match c.expr_res.get(&arg.expr) {
        Some(&ExprRes::Closure { thunk, .. }) => thunk_escapes_param(c, sum, thunk.0, false),
        Some(&ExprRes::FnVal(fid)) => thunk_escapes_param(c, sum, fid.0, true),
        _ => if let Ty::Closure { params, ret, .. } = c.types.get(c.ty_of(arg.expr)) {
            c.expr_res.values().any(|r| match *r {
                ExprRes::Closure { thunk, .. } => {
                    let s = &c.fns[thunk.0 as usize];
                    !s.fallible && s.errs.is_empty() && s.recv.is_none() && s.ret == *ret
                        && s.params.len() == params.len() + 1
                        && s.params[1..].iter().zip(params).all(|((_, pt, _), p)| pt == p)
                        && thunk_escapes_param(c, sum, thunk.0, false)
                }
                ExprRes::FnVal(fid) => {
                    let s = &c.fns[fid.0 as usize];
                    !s.fallible && s.errs.is_empty() && s.recv.is_none() && s.ret == *ret
                        && s.params.len() == params.len()
                        && s.params.iter().zip(params).all(|((_, pt, _), p)| pt == p)
                        && thunk_escapes_param(c, sum, fid.0, true)
                }
                _ => false,
            })
        } else { false },
    }
}
