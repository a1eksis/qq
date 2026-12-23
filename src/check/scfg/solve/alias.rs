use super::*;

#[derive(Clone, Copy)]
struct AliasPlace { key: u64, group: usize, mutable: bool, index: u64, expr: Option<ExprId> }

fn place_for_expr(cfg: &Scfg, eid: ExprId) -> u32 {
    if let Some(&place) = cfg.expr_places.get(&eid.0) { return place; }
    cfg.ops.iter().find_map(|op| {
        if op.origin_expr != eid.0 { return None; }
        let pid = match op.kind {
            SC_BORROW => op.place,
            SC_COPY | SC_MOVE | SC_ASSIGN => if op.place != SC_NO { op.place } else { op.src },
            _ => SC_NO,
        };
        (pid != SC_NO).then_some(pid)
    }).unwrap_or(SC_NO)
}

fn tagged_key(base: u64, tag: u64) -> u64 {
    if base == u64::MAX { return base; }
    (base & !(0x0fff_ffffu64 << 24)) | ((tag & 0x0fff_ffff) << 24)
}

fn local_key(c: &Checked, cfg: &Scfg, eid: ExprId, name: &str, tag: u64) -> u64 {
    let root = root_key(cfg, place_for_expr(cfg, eid));
    if root != u64::MAX { return tagged_key(root, tag); }
    if name == "self" { return tagged_key((SC_ROOT_PARAM as u64) << 56, tag); }
    if let Some(sig) = c.fns.get(cfg.fn_id as usize)
        && let Some(i) = sig.params.iter().position(|p| p.0 == name) {
        return tagged_key((SC_ROOT_PARAM as u64) << 56 | (i as u64 + 1), tag);
    }
    u64::MAX
}

fn field_index(c: &Checked, cfg: &Scfg, eid: ExprId) -> Option<u64> {
    if let Some(ExprRes::FieldAccess(_, index)) = c.expr_res.get(&eid) { return Some(*index as u64); }
    let pid = place_for_expr(cfg, eid);
    let p = cfg.places.get(pid as usize)?;
    let start = p.projection_start as usize;
    let end = start.checked_add(p.projection_len as usize)?.min(cfg.projections.len());
    cfg.projections[start..end].iter().rev().find_map(|pr| {
        (pr.origin_expr == eid.0 && pr.kind == SC_PROJ_FIELD).then_some(pr.value as u64)
    })
}

/// Build the same root and field-tag encoding as Selfhost's `expr_place_key`.
pub(super) fn expr_key(c: &Checked, cfg: &Scfg, eid: ExprId, _depth: u8) -> u64 {
    let mut cur = eid;
    let mut fields = Vec::new();
    for _ in 0..16 {
        let expr = c.program.arena.get_expr(cur).0;
        match expr {
            Expr::AddrOf(inner) | Expr::Deref(inner) | Expr::Try(inner) => cur = *inner,
            Expr::Cast { inner, .. } => cur = *inner,
            Expr::Slice { base, .. } | Expr::Index { base, .. } => { fields.clear(); cur = *base; }
            Expr::Field { base, name } => {
                if name == "ptr" { fields.clear(); cur = *base; continue; }
                let Some(index) = field_index(c, cfg, cur) else { return u64::MAX };
                fields.push(index); cur = *base;
            }
            Expr::Ident(_) => {
                let root = match c.expr_res.get(&cur) {
                    Some(ExprRes::Global(g)) => (SC_ROOT_GLOBAL as u64) << 56 | g.0 as u64,
                    Some(ExprRes::Local(name)) => local_key(c, cfg, cur, name, 0),
                    Some(ExprRes::SelfField(_, index)) => { fields.push(*index as u64); (SC_ROOT_PARAM as u64) << 56 }
                    Some(ExprRes::WithField(name, _, index)) => { fields.push(*index as u64); local_key(c, cfg, cur, name, 0) }
                    _ => return u64::MAX,
                };
                let tag = fields.iter().rev().fold(0u64, |tag, index| tag.wrapping_mul(31).wrapping_add(index + 1) & 0x0fff_ffff);
                return tagged_key(root, tag);
            }
            _ => return u64::MAX,
        }
    }
    u64::MAX
}

fn const_index(c: &Checked, eid: ExprId) -> u64 {
    let mut id = eid;
    if let Expr::AddrOf(inner) = c.program.arena.get_expr(id).0 { id = *inner; }
    if let Expr::Field { base, name } = c.program.arena.get_expr(id).0 && name != "ptr" { id = *base; }
    if let Expr::Index { idx, .. } = c.program.arena.get_expr(id).0
        && let Expr::Int(n) = c.program.arena.get_expr(*idx).0 { return n.saturating_add(1); }
    0
}

fn ref_ty(c: &Checked, ty: crate::types::TyId) -> bool {
    matches!(c.types.get(ty), Ty::Ptr { .. } | Ty::Slice { .. } | Ty::Str | Ty::Bytes | Ty::Array { .. })
}

fn mutable_ref_ty(c: &Checked, ty: crate::types::TyId) -> bool {
    matches!(c.types.get(ty), Ty::Ptr { is_const: false, .. } | Ty::Slice { is_const: false, .. } | Ty::Bytes)
}

fn conflicts(c: &Checked, cfg: &Scfg, st: &State, vals: &[AliasPlace], dynamic: bool) -> bool {
    vals.iter().enumerate().any(|(i, a)| vals.iter().skip(i + 1).any(|b| {
        a.group != b.group && (a.mutable || b.mutable)
            && (a.expr.is_some() || b.expr.is_some())
            && !(a.index != 0 && b.index != 0 && a.index != b.index)
            && !split::disjoint_exprs(c, cfg, st, a.expr, b.expr, dynamic)
            && overlap(a.key, b.key)
    }))
}

#[allow(clippy::too_many_arguments)]
fn push_expr_borrows(c: &Checked, cfg: &Scfg, st: &State, group: usize, eid: ExprId, mutable: bool, out: &mut Vec<AliasPlace>, depth: u8) {
    if depth >= 8 { return; }
    match c.program.arena.get_expr(eid).0 {
        Expr::StructLit { fields, .. } => {
            for f in fields { push_expr_borrows(c, cfg, st, group, f.value, mutable, out, depth + 1); }
            return;
        }
        Expr::ArrayLit(items) => {
            for &item in items { push_expr_borrows(c, cfg, st, group, item, mutable, out, depth + 1); }
            return;
        }
        Expr::Call { callee, .. } => {
            if let Expr::Field { base, .. } = c.program.arena.get_expr(*callee).0 && !namespace_expr(c, *base) {
                push_expr_borrows(c, cfg, st, group, *base, mutable, out, depth + 1);
            }
            return;
        }
        _ => {}
    }
    let key = expr_key(c, cfg, eid, 0);
    if key == u64::MAX { return; }
    let ty = c.ty_of(eid);
    let index = const_index(c, eid);
    let add = |out: &mut Vec<AliasPlace>, key| out.push(AliasPlace { key, group, mutable, index, expr: Some(eid) });
    add(out, key);
    if ref_ty(c, ty) {
        for d in st.deps.iter().filter(|d| d.place == key && d.kind != 3) { add(out, d.target); }
    }
}

fn nested_mutations(c: &Checked, cfg: &Scfg, st: &State, sum: &Summary, eid: ExprId, out: &mut Vec<u64>, depth: u8) {
    if depth >= 16 { return; }
    match c.program.arena.get_expr(eid).0 {
        Expr::Call { callee, args, .. } => {
            let cs = call_summary(c, sum, eid.0);
            let mut_mask = cs.mut_p | cs.scalar_mut | cs.close_p;
            if implicit_receiver(c, *callee) && !cs.is_arena && mut_mask & 1 != 0 {
                out.push((SC_ROOT_PARAM as u64) << 56);
            }
            if let Expr::Field { base, .. } = c.program.arena.get_expr(*callee).0 {
                nested_mutations(c, cfg, st, sum, *base, out, depth + 1);
                if !cs.is_arena && cs.ret_a & 1 == 0 && mut_mask & 1 != 0 {
                    let key = expr_key(c, cfg, *base, 0);
                    if key != u64::MAX {
                        out.push(key);
                        if (cs.mut_p | cs.close_p) & 1 != 0 {
                            for d in st.deps.iter().filter(|d| d.place == key && d.kind == 1) { out.push(d.target); }
                        }
                    }
                }
            }
            for (i, arg) in args.iter().enumerate() {
                nested_mutations(c, cfg, st, sum, arg.value, out, depth + 1);
                let pi = c.call_arg_order.get(&eid).and_then(|v| v.get(i)).copied().unwrap_or(i);
                let bit = if pi < 63 { 1u64 << (pi + 1) } else { 0 };
                if cs.ret_a & bit == 0 && !arena_ty(c, c.ty_of(arg.value)) && mut_mask & bit != 0 {
                    let key = expr_key(c, cfg, arg.value, 0);
                    if key != u64::MAX {
                        out.push(key);
                        if (cs.mut_p | cs.close_p) & bit != 0 {
                            for d in st.deps.iter().filter(|d| d.place == key && d.kind == 1) { out.push(d.target); }
                        }
                    }
                }
            }
            for gi in 0..63 { if cs.glob_mut & (1 << gi) != 0 { out.push((SC_ROOT_GLOBAL as u64) << 56 | gi); } }
        }
        Expr::Field { base, .. } | Expr::Deref(base) | Expr::AddrOf(base) | Expr::Try(base) => nested_mutations(c, cfg, st, sum, *base, out, depth + 1),
        Expr::GenericRef { base, .. } | Expr::Cast { inner: base, .. } | Expr::Unary { inner: base, .. } => nested_mutations(c, cfg, st, sum, *base, out, depth + 1),
        Expr::Binary { lhs, rhs, .. } | Expr::Coalesce { lhs, rhs } => { nested_mutations(c, cfg, st, sum, *lhs, out, depth + 1); nested_mutations(c, cfg, st, sum, *rhs, out, depth + 1); }
        Expr::Index { base, idx, .. } => { nested_mutations(c, cfg, st, sum, *base, out, depth + 1); nested_mutations(c, cfg, st, sum, *idx, out, depth + 1); }
        Expr::Slice { base, start, end } => {
            nested_mutations(c, cfg, st, sum, *base, out, depth + 1);
            if let Some(x) = start { nested_mutations(c, cfg, st, sum, *x, out, depth + 1); }
            if let Some(x) = end { nested_mutations(c, cfg, st, sum, *x, out, depth + 1); }
        }
        Expr::ArrayLit(items) => for x in items { nested_mutations(c, cfg, st, sum, *x, out, depth + 1); },
        Expr::StructLit { fields, .. } => for f in fields { nested_mutations(c, cfg, st, sum, f.value, out, depth + 1); },
        Expr::IfExpr { cond, .. } => nested_mutations(c, cfg, st, sum, *cond, out, depth + 1),
        Expr::FStr(parts) => for p in parts { if let crate::ast::FPart::Expr(x, _) = p { nested_mutations(c, cfg, st, sum, *x, out, depth + 1); } },
        _ => {}
    }
}

fn call_sig(c: &Checked, callee: ExprId) -> Option<&crate::check::FnSig> {
    let fid = match c.expr_res.get(&callee)? { ExprRes::Fn(fid) | ExprRes::FnVal(fid) => *fid, ExprRes::MethodCall { func, .. } => *func, _ => return None };
    c.fns.get(fid.0 as usize)
}

fn implicit_receiver(c: &Checked, callee: ExprId) -> bool {
    matches!(c.program.arena.get_expr(callee).0, Expr::Ident(_))
        && call_sig(c, callee).is_some_and(|f| f.recv.is_some() || f.recv_enum.is_some())
}

pub(super) fn literal_alias(c: &Checked, cfg: &Scfg, st: &State, sum: &Summary, eid: ExprId) -> bool {
    let e = c.program.arena.get_expr(eid).0;
    let (vals, field_types): (Vec<ExprId>, Vec<crate::types::TyId>) = match e {
        Expr::ArrayLit(items) => {
            let elem = match c.types.get(c.ty_of(eid)) { Ty::Array { inner, .. } | Ty::Slice { inner, .. } => *inner, _ => c.types.error };
            (items.clone(), vec![elem; items.len()])
        }
        Expr::StructLit { fields, .. } => {
            let vals = fields.iter().map(|f| f.value).collect();
            let types = fields.iter().enumerate().map(|(i, f)| {
                let Ty::Struct(sid) = c.types.get(c.ty_of(eid)) else { return c.types.error };
                let Some(info) = c.types.structs.get(sid.0 as usize) else { return c.types.error };
                let index = f.name.as_deref().and_then(|name| info.field_index(name)).unwrap_or(i);
                info.fields.get(index).map_or(c.types.error, |field| field.ty)
            }).collect();
            (vals, types)
        }
        _ => return false,
    };
    if vals.len() < 2 { return false; }
    let mut places = Vec::new();
    for (group, value) in vals.into_iter().enumerate() {
        let ty = c.ty_of(value);
        let mut nested = Vec::new();
        nested_mutations(c, cfg, st, sum, value, &mut nested, 0);
        for key in nested { places.push(AliasPlace { key, group, mutable: true, index: 0, expr: None }); }
        if matches!(c.types.get(ty), Ty::Bool | Ty::Int { .. } | Ty::Float { .. }) { continue; }
        let field_ty = field_types.get(group).copied().unwrap_or(c.types.error);
        push_expr_borrows(c, cfg, st, group, value, mutable_ref_ty(c, if field_ty != c.types.error { field_ty } else { ty }), &mut places, 0);
    }
    conflicts(c, cfg, st, &places, false)
}

pub(super) fn lhs_alias(c: &Checked, cfg: &Scfg, st: &State, sum: &Summary, dst: u32, rhs: ExprId) -> bool {
    let Some(p) = cfg.places.get(dst as usize) else { return false };
    if p.projection_len == 0 { return false; }
    let key = place_key(cfg, dst);
    let root = root_key(cfg, dst);
    let mut lhs = Vec::new();
    if root_kind(root) != SC_ROOT_TEMP { lhs.push(key); }
    for d in &st.deps {
        if (d.place == key || d.place == root) && d.kind != 3 {
            lhs.push(d.target);
            for d2 in st.deps.iter().filter(|d2| d2.place == d.target && d2.kind != 3) { lhs.push(d2.target); }
        }
    }
    let mut muts = Vec::new();
    nested_mutations(c, cfg, st, sum, rhs, &mut muts, 0);
    lhs.iter().any(|a| muts.iter().any(|b| overlap(*a, *b)))
}

pub(super) fn check_alias(c: &Checked, cfg: &Scfg, st: &State, facts: &Facts, sum: &Summary, op: ScfgOp) -> bool {
    if op.origin_expr == SC_NO { return false; }
    let eid = ExprId(op.origin_expr);
    let Expr::Call { callee, args, .. } = c.program.arena.get_expr(eid).0 else { return false };
    if matches!(super::super::summary::resolved_call(c, op.origin_expr), Some(ExprRes::Builtin(Builtin::Assert | Builtin::Trap | Builtin::ComptimeError | Builtin::Load | Builtin::Cast(_) | Builtin::Rt(crate::mir::RuntimeFn::Exit)))) { return false; }
    let cs = call_summary(c, sum, op.origin_expr);
    let implicit_self = op.place == SC_NO && implicit_receiver(c, *callee);
    let total = op.target as usize + usize::from(op.place != SC_NO || implicit_self) + usize::from(cs.glob_mut != 0);
    if total < 2 { return false; }
    let dynamic = super::super::summary::direct_call_id(c, op.origin_expr).is_some() && cs.ret_b == 0 && cs.ret_a == 0 && super::super::summary::call_store_edges(c, sum, op.origin_expr).is_empty();
    let mut vals = Vec::with_capacity(total * 3);
    let mut group = 0;
    if implicit_self {
        vals.push(AliasPlace { key: (SC_ROOT_PARAM as u64) << 56, group, mutable: (cs.mut_p | cs.scalar_mut | cs.close_p) & 1 != 0, index: 0, expr: None });
        group += 1;
    } else if op.place != SC_NO {
        let key = place_key(cfg, op.place);
        let recv = match c.program.arena.get_expr(eid).0 {
            Expr::Call { callee, .. } => match c.program.arena.get_expr(*callee).0 { Expr::Field { base, .. } => Some(*base), _ => None },
            _ => None,
        };
        if key != u64::MAX && root_kind(key) != SC_ROOT_TEMP {
            vals.push(AliasPlace { key, group, mutable: (cs.mut_p | cs.scalar_mut | cs.close_p) & 1 != 0, index: 0, expr: recv });
        }
        if recv.is_some_and(|r| matches!(c.types.get(c.ty_of(r)), Ty::Ptr { .. } | Ty::Slice { .. } | Ty::Str | Ty::Bytes)) {
            for d in st.deps.iter().filter(|d| d.place == key && d.kind == 1) {
                vals.push(AliasPlace { key: d.target, group, mutable: (cs.mut_p | cs.scalar_mut | cs.close_p) & 1 != 0, index: 0, expr: recv });
            }
        }
        if let Some(recv) = recv {
            let mut nested = Vec::new();
            nested_mutations(c, cfg, st, sum, recv, &mut nested, 0);
            for key in nested { vals.push(AliasPlace { key, group, mutable: true, index: 0, expr: None }); }
        }
        group += 1;
    }
    for (i, arg) in args.iter().enumerate().take((op.target as usize).min(args.len())) {
        let pid = cfg.values.get(op.aux as usize + i).copied().unwrap_or(SC_NO);
        let pi = c.call_arg_order.get(&eid).and_then(|v| v.get(i)).copied().unwrap_or(i);
        let bit = if pi < 63 { 1u64 << (pi + 1) } else { 0 };
        let ty = c.ty_of(arg.value);
        let mut nested = Vec::new();
        nested_mutations(c, cfg, st, sum, arg.value, &mut nested, 0);
        for key in nested { vals.push(AliasPlace { key, group, mutable: true, index: 0, expr: None }); }
        if matches!(c.types.get(ty), Ty::Bool | Ty::Int { .. } | Ty::Float { .. }) { group += 1; continue; }
        let param_ty = call_sig(c, *callee).and_then(|f| f.params.get(pi)).map(|p| p.1).unwrap_or(ty);
        let mut mutable = (cs.mut_p | cs.scalar_mut | cs.close_p) & bit != 0 || (facts.owns(ty) && facts.owns(param_ty));
        if matches!(c.types.get(param_ty), Ty::Ptr { is_const: false, .. } | Ty::Slice { is_const: false, .. } | Ty::Bytes) { mutable = true; }
        if param_ty == ty && mutable_ref_ty(c, ty) { mutable = true; }
        if arena_ty(c, ty) { mutable = false; }
        if matches!(c.types.get(param_ty), Ty::Str | Ty::Ptr { is_const: true, .. } | Ty::Slice { is_const: true, .. }) { mutable = false; }
        let index = const_index(c, arg.value);
        let direct = expr_key(c, cfg, arg.value, 0);
        let ptr_field = direct != u64::MAX && matches!(c.program.arena.get_expr(arg.value).0, Expr::Field { .. }) && matches!(c.types.get(ty), Ty::Ptr { .. });
        let direct = if ptr_field { u64::MAX } else { direct };
        let key = if direct != u64::MAX { direct } else { place_key(cfg, pid) };
        if !ptr_field && key != u64::MAX && (direct != u64::MAX || root_kind(key) != SC_ROOT_TEMP) {
            vals.push(AliasPlace { key, group, mutable, index, expr: Some(arg.value) });
        }
        let dep_mut = mutable && !((cs.scalar_mut & bit != 0) && (cs.mut_p | cs.close_p) & bit == 0);
        if (ref_ty(c, ty) || is_view_ty(c, ty)) && key != u64::MAX {
            for d in st.deps.iter().filter(|d| (d.place == place_key(cfg, pid) || (direct != u64::MAX && d.place == direct)) && d.kind != 3) {
                let dep_mut = dep_mut && !(d.kind == 0 && matches!(c.types.get(ty), Ty::Ptr { inner, .. } if matches!(c.types.get(*inner), Ty::Struct(_))));
                vals.push(AliasPlace { key: d.target, group, mutable: dep_mut, index, expr: Some(arg.value) });
                for d2 in st.deps.iter().filter(|d2| d2.place == d.target && d2.kind != 3) {
                    vals.push(AliasPlace { key: d2.target, group, mutable: dep_mut, index, expr: Some(arg.value) });
                }
            }
        }
        if matches!(c.program.arena.get_expr(arg.value).0, Expr::ArrayLit(_) | Expr::StructLit { .. }) {
            push_expr_borrows(c, cfg, st, group, arg.value, mutable, &mut vals, 0);
        }
        group += 1;
    }
    for gi in 0..63 { if cs.glob_mut & (1 << gi) != 0 { vals.push(AliasPlace { key: (SC_ROOT_GLOBAL as u64) << 56 | gi, group, mutable: true, index: 0, expr: None }); } }
    conflicts(c, cfg, st, &vals, dynamic)
}

pub(super) fn index_alias(c: &Checked, cfg: &Scfg, st: &State, sum: &Summary, base: u32, base_eid: ExprId, index: ExprId) -> bool {
    let mut muts = Vec::new();
    nested_mutations(c, cfg, st, sum, index, &mut muts, 0);
    if muts.is_empty() { return false; }
    let bk = place_key(cfg, base); let brk = root_key(cfg, base); let bpk = expr_key(c, cfg, base_eid, 0);
    let mut keys = Vec::new();
    if bk != u64::MAX && root_kind(brk) != SC_ROOT_TEMP { keys.push(bk); }
    if bpk != u64::MAX { keys.push(bpk); }
    for d in &st.deps {
        if (d.place == bk || d.place == brk || (bpk != u64::MAX && d.place == bpk)) && d.kind != 3 {
            keys.push(d.target);
            for d2 in st.deps.iter().filter(|d2| d2.place == d.target && d2.kind != 3) { keys.push(d2.target); }
        }
    }
    keys.iter().any(|a| muts.iter().any(|b| overlap(*a, *b)))
}
