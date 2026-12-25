//! Storage affected while evaluating an operand of a call or literal.
use super::*;

// Only Vec and Buf have a checked storage pointer whose copies stay tied to the owner.
// Their direct realloc replaces the backing without moving the receiver's pointer slot.
pub(super) fn direct_reallocation(c: &Checked, cfg: &Scfg, dst: &ScfgPlace, rhs: ExprId) -> bool {
    if dst.projection_len != 1 || dst.root_kind != SC_ROOT_PARAM || dst.root != 0 { return false; }
    let Some(field) = cfg.projections.get(dst.projection_start as usize) else { return false };
    if field.kind != SC_PROJ_FIELD || field.value != 0 { return false; }
    let Some(ExprRes::SelfField(owner, 0)) = c.expr_res.get(&ExprId(field.origin_expr)) else { return false };
    let a = &c.program.arena;
    let Expr::Trust { body, .. } = a.get_expr(rhs).0 else { return false };
    let [stmt] = body.as_slice() else { return false };
    let crate::ast::Stmt::Expr(result) = *a.get_stmt(*stmt).0 else { return false };
    let uncast = |id| match *a.get_expr(id).0 { Expr::Cast { inner, .. } => inner, _ => id };
    let call = uncast(result);
    let Expr::Call { args, .. } = a.get_expr(call).0 else { return false };
    let [ptr, size] = args.as_slice() else { return false };
    if !matches!(super::super::super::summary::resolved_call(c, call.0),
        Some(ExprRes::Builtin(Builtin::Rt(crate::mir::RuntimeFn::Realloc)))) { return false; }
    if !matches!(c.expr_res.get(&uncast(ptr.value)), Some(ExprRes::SelfField(s, 0)) if s == owner) { return false; }
    let modules = &c.program.modules;
    if crate::check::vec_buf_record(&c.types, *owner, |i| &modules[i].name, |i| modules[i].is_std).is_none() { return false; }
    // Blocks, nested calls and unknown size computations retain the full alias check.
    match *a.get_expr(size.value).0 {
        Expr::Binary { lhs, rhs, .. } => scalar_leaf(c, lhs) && scalar_leaf(c, rhs),
        _ => scalar_leaf(c, size.value),
    }
}

fn plain_slot_ty(c: &Checked, ty: crate::types::TyId, depth: u8) -> bool {
    if is_scalar_ty(c, ty) {
        return true;
    }
    if depth >= 16 {
        return false;
    }
    match c.types.get(ty) {
        Ty::Array { inner, len } => *len == 0 || plain_slot_ty(c, *inner, depth + 1),
        Ty::Opt(inner) => plain_slot_ty(c, *inner, depth + 1),
        Ty::Struct(sid) => c.types.structs.get(sid.0 as usize).is_some_and(|info| {
            info.fields
                .iter()
                .all(|f| plain_slot_ty(c, f.ty, depth + 1))
        }),
        Ty::Enum(eid) => c.types.enums.get(eid.0 as usize).is_some_and(|info| {
            info.variants
                .iter()
                .flat_map(|v| &v.fields)
                .all(|(_, ty, _)| plain_slot_ty(c, *ty, depth + 1))
        }),
        _ => false,
    }
}

// Only dependencies for pointer-free storage can share the array root without
// hiding a nested pointee alias. Deeper edges remain conservative in the caller.
pub(super) fn direct_slot_dep(c: &Checked, eid: ExprId, d: &Dep) -> bool {
    let Expr::AddrOf(inner) = *c.program.arena.get_expr(eid).0 else {
        return false;
    };
    d.kind == 1 && plain_slot_ty(c, c.ty_of(inner), 0)
}

pub(super) fn record(out: &mut Vec<u64>, key: u64, mut fields: u64) {
    if key == u64::MAX {
        return;
    }
    if fields == 0 || fields & (1 << 63) != 0 {
        out.push(key);
        return;
    }
    while fields != 0 {
        out.push(compose_field(key, u64::from(fields.trailing_zeros())));
        fields &= fields - 1;
    }
}

// A pointer-valued call, field or dereference can have a different target from
// its syntactic root. Use its evaluated value to recover the stored pointer.
fn pointer_value(c: &Checked, cfg: &Scfg, id: ExprId, key: u64) -> u64 {
    if matches!(c.program.arena.get_expr(id).0, Expr::Ident(_)) {
        return key;
    }
    cfg.ops
        .iter()
        .rev()
        .find_map(|op| {
            if op.origin_expr != id.0
                || op.dst == SC_NO
                || !matches!(op.kind, SC_ASSIGN | SC_MOVE | SC_COPY | SC_BORROW | SC_CALL)
            {
                return None;
            }
            let dst = place_key(cfg, op.dst);
            (root_kind(dst) == SC_ROOT_TEMP && dst == root_only(dst)).then_some(dst)
        })
        .unwrap_or(key)
}

// A non-owning descriptor replacement can be a scalar mutation. Follow the
// address of the descriptor without treating its old elements as overwritten.
pub(super) fn argument(
    c: &Checked,
    cfg: &Scfg,
    st: &State,
    id: ExprId,
    full: bool,
    fields: u64,
    out: &mut Vec<u64>,
) {
    let mut first = out.len();
    if let Expr::AddrOf(inner) = *c.program.arena.get_expr(id).0 {
        target(c, cfg, st, inner, out);
    } else {
        let key = expr_key(c, cfg, id, 0);
        record(out, key, fields);
        if matches!(c.types.get(c.ty_of(id)), Ty::Ptr { .. }) {
            let src = pointer_value(c, cfg, id, key);
            if src == u64::MAX {
                return;
            }
            first = out.len();
            for d in st.deps.iter().filter(|d| d.place == src && d.physical()) {
                record(out, d.target, fields);
            }
        }
    }
    // Only a write through the descriptor can reach its backing.
    if full {
        for i in first..out.len() {
            let key = out[i];
            out.extend(
                st.deps
                    .iter()
                    .filter(|d| d.place == key && d.physical() && d.kind == 1)
                    .map(|d| d.target),
            );
        }
    }
}

pub(super) fn target(c: &Checked, cfg: &Scfg, st: &State, mut id: ExprId, out: &mut Vec<u64>) {
    let key = expr_key(c, cfg, id, 0);
    record(out, key, 0);
    while let Expr::Field { base, .. } | Expr::Deref(base) = *c.program.arena.get_expr(id).0 {
        if matches!(c.types.get(c.ty_of(base)), Ty::Ptr { .. }) {
            let prefix = expr_key(c, cfg, base, 0);
            let src = pointer_value(c, cfg, base, prefix);
            if src == u64::MAX {
                return;
            }
            for d in st.deps.iter().filter(|d| d.place == src && d.physical()) {
                let projected = copy_dep_place(key, d.target, prefix).unwrap_or(d.target);
                record(out, projected, 0);
            }
            return;
        }
        id = base;
    }
}
// The summary records only a shallow receiver field. It is exact for a
// scalar-only receiver, which cannot alias a sibling through a pointer.
pub(super) fn receiver_fields(c: &Checked, sig: &crate::check::FnSig, fields: u64) -> u64 {
    if fields == 0 || fields & (1 << 63) != 0 || sig.recv_enum.is_some() {
        return 0;
    }
    let Some(receiver) = sig.recv.and_then(|sid| c.types.structs.get(sid.0 as usize)) else {
        return 0;
    };
    if receiver.fields.iter().any(|f| !is_scalar_ty(c, f.ty)) {
        return 0;
    }
    fields
}
