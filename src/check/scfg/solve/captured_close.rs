//! Explicit closes of closure bindings, including aliases and helper calls.
use super::*;

pub(crate) const DIAG_CAPTURE_CLOSE: u8 = 38;
pub(crate) const DIAG_OWNED_CLOSE: u8 = 39;
pub(crate) const DIAG_CAPTURE_ELEMENT: u8 = 40;
pub(crate) const DIAG_CAPTURE_MOVE: u8 = 41;

fn binding(c: &Checked, cfg: &Scfg, mut id: ExprId) -> Option<u64> {
    let param = (SC_ROOT_PARAM as u64) << 56;
    loop {
        match c.expr_res.get(&id) {
            Some(ExprRes::Capture(i, _)) => return Some(param | (SC_CAPTURE_BASE + *i as u64)),
            Some(ExprRes::SelfField(sid, _)) if cfg.function(c).is_some_and(|f|
                c.types.owned_invoke(*sid) == Some(f.id)) => return Some(param),
            _ => {}
        }
        id = match c.program.arena.get_expr(id).0 {
            Expr::Field { base, .. } | Expr::Index { base, .. } | Expr::Deref(base)
            | Expr::AddrOf(base) | Expr::Cast { inner: base, .. } => *base,
            _ => return None,
        };
    }
}

fn name<'a>(c: &'a Checked, cfg: &Scfg, root: u64) -> Option<&'a str> {
    let index = root & 0x00ff_ffff;
    if index == 0 { return Some("self"); }
    let i = index.checked_sub(SC_CAPTURE_BASE)? as usize;
    cfg.expr_places.keys().find_map(|&expr| {
        let id = ExprId(expr);
        if matches!(c.expr_res.get(&id), Some(ExprRes::Capture(j, _)) if *j == i)
            && let Expr::Ident(n) = c.program.arena.get_expr(id).0 { return Some(n.as_str()); }
        None
    })
}

pub(super) fn message(c: &Checked, cfg: &Scfg, d: &Diag) -> Option<String> {
    let n = name(c, cfg, d.place)?;
    Some(if d.kind == DIAG_CAPTURE_MOVE {
        format!("cannot move captured owning variable '{n}' out of closure")
    } else if d.kind == DIAG_CAPTURE_ELEMENT {
        format!("cannot manually close element borrowed from '{n}'")
    } else {
        format!("cannot close captured variable '{n}' inside closure")
    })
}

fn target(c: &Checked, cfg: &Scfg, st: &State, pid: u32, id: ExprId) -> Option<(u8, u64)> {
    let receiver = (SC_ROOT_PARAM as u64) << 56;
    if let Some(key) = binding(c, cfg, id) {
        return Some((if key == receiver { DIAG_OWNED_CLOSE } else { DIAG_CAPTURE_CLOSE }, key));
    }
    // Closing a local record need not close the owners its fields borrow.
    let key = place_key(cfg, pid);
    let place = if matches!(c.types.get(c.ty_of(id)), Ty::Ptr { .. } | Ty::Iface(_)) { key }
    else if let Expr::Deref(base) | Expr::Field { base, .. } = c.program.arena.get_expr(id).0
        && matches!(c.types.get(c.ty_of(*base)), Ty::Ptr { .. }) { root_only(key) }
    else { return None };
    for d in &st.deps {
        if d.place != place || !d.closes_target() || root_kind(d.target) != SC_ROOT_PARAM { continue; }
        let key = root_only(d.target);
        let kind = if key == receiver {
            let Some(f) = cfg.function(c) else { continue };
            if f.recv.and_then(|s| c.types.owned_invoke(s)) != Some(f.id) { continue; }
            DIAG_OWNED_CLOSE
        } else {
            if name(c, cfg, key).is_none() { continue; }
            DIAG_CAPTURE_CLOSE
        };
        let element = st.trust == 0 && root_kind(place) != SC_ROOT_TEMP && key != d.target;
        return Some((if element { DIAG_CAPTURE_ELEMENT } else { kind }, key));
    }
    None
}

#[allow(clippy::too_many_arguments)]
pub(super) fn check(c: &Checked, cfg: &Scfg, st: &State, pid: u32, id: Option<ExprId>, span: ScfgSpan,
                    emit_it: bool, out: &mut Vec<Diag>) -> bool {
    let Some((kind, key)) = id.and_then(|id| target(c, cfg, st, pid, id)) else { return false };
    if emit_it { emit(out, diag(kind, cfg, key, span, ScfgSpan::default(), ScfgSpan::default())); }
    true
}
