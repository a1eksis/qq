//! Propagate call summaries through receiver and argument slots.
use super::*;
use super::super::summary::{call_store_edges, call_summary, closes_value, direct_call_id, resolved_call};
use super::super::args::actual_args;

impl Walk<'_> {
    fn scalar_storage(&self, mut id: ExprId) -> bool {
        for _ in 0..16 {
            match self.c.program.arena.get_expr(id).0 {
                Expr::Binary { lhs, .. } => id = *lhs,
                Expr::Cast { inner, .. } => id = *inner,
                Expr::Field { base, name } if name == "ptr" => return self.c.vec_buf_elem(self.c.ty_of(*base))
                    .is_some_and(|(_, _, elem)| !self.facts.escape(elem)),
                Expr::Ident(_) => {
                    let Some(ExprRes::SelfField(sid, 0)) = self.c.expr_res.get(&id) else { return false };
                    let record = &self.c.types.structs[sid.0 as usize];
                    let standard = super::super::super::safety_util::std_short_name(&self.c.program.modules, record.module);
                    let container = standard == Some("str") && record.name == "Buf"
                        || standard == Some("vec") && record.generic_origin.as_ref().is_some_and(|(_, name, args)| name == "Vec" && args.len() == 1);
                    return container && matches!(self.c.types.get(self.c.ty_of(id)), Ty::Ptr { inner, .. }
                        if !self.facts.escape(*inner));
                }
                _ => return false,
            }
        }
        false
    }

    fn copied_views(&self, destination: ExprId, source: ExprId) -> bool {
        if !self.scalar_storage(destination) { return true; }
        let source = super::super::super::safety_util::peel_casts(&self.c.program.arena, source);
        match *self.c.types.get(self.c.ty_of(source)) {
            Ty::Ptr { inner, .. } => self.facts.escape(inner),
            _ => true,
        }
    }

    pub(super) fn call(&mut self, id: ExprId, callee: ExprId, args: &[crate::ast::CallArg]) -> Mask {
        self.has_calls = true;
        let c = self.c;
        let ce = c.program.arena.get_expr(callee).0;
        let mut recv = EMPTY;
        if let Expr::Field { base, .. } = ce
            && !matches!(self.c.expr_res.get(base), None | Some(ExprRes::Fn(..) | ExprRes::FnVal(..)
                | ExprRes::MethodCall { .. } | ExprRes::Builtin(..) | ExprRes::ExternFn(..)
                | ExprRes::EnumVal(..) | ExprRes::Const(..) | ExprRes::ConstStr(..) | ExprRes::ConstArray(..)))
        {
            recv = self.expr(*base);
        }
        let implicit_receiver = matches!(ce, Expr::Ident(_)) && direct_call_id(self.c, id.0).is_some_and(|f| {
            let sig = &self.c.fns[f as usize]; sig.recv.is_some() || sig.recv_enum.is_some()
        });
        if implicit_receiver { recv = SELF; }
        let recv_param = matches!(ce, Expr::Field { base, .. } if self.direct_param(*base))
            || implicit_receiver;
        let recv_global = match ce { Expr::Field { base, .. } => self.global_root(*base), _ => 0 };
        let cs = call_summary(self.c, self.sum, id.0);
        self.cur.glob_mut |= cs.glob_mut;
        if closes_value(self.c, id.0) {
            let mut arg = None;
            let mut argument = EMPTY;
            for actual in actual_args(c, id.0) {
                let value = self.expr(actual.expr);
                if arg.is_none() { arg = Some(actual); argument = value; }
            }
            if let Expr::Field { base, .. } = ce {
                self.cur.mut_p |= recv.0 | recv.1;
                if (recv.0 | recv.1) & 1 != 0 { self.mark_self_mut(*base); }
            }
            self.cur.glob_mut |= recv_global;
            let m = if recv_param { recv } else {
                arg.filter(|a| self.direct_param(a.expr)).map_or(EMPTY, |_| argument)
            };
            self.cur.close_p |= m.0 | m.1;
            self.cur.mut_p |= m.0 | m.1;
            return EMPTY;
        }
        let builtin = resolved_call(self.c, id.0);
        if matches!(builtin, Some(ExprRes::Builtin(Builtin::Store | Builtin::MemCopy))) && args.len() >= 2 {
            let d = self.expr(args[0].value);
            let s = self.expr(args[1].value);
            if matches!(builtin, Some(ExprRes::Builtin(Builtin::Store))) {
                let global = self.global_root(args[0].value);
                self.cur.glob_mut |= global;
                if global != 0 { self.global_escape(s); }
                if self.view(args[1].value) { self.add_edges(d, s); }
            } else if self.copied_views(args[0].value, args[1].value) {
                // Copying a descriptor retains its views. Copying scalar elements does not.
                self.add_edges(d, s);
            }
            self.cur.mut_p |= d.0 | d.1;
            if (d.0 | d.1) & 1 != 0 { self.cur.mut_self_fmask |= 1 << 63; }
            if (d.0 | d.1) & 2 != 0 { self.cur.mut_p0_fmask |= 1 << 63; }
            return EMPTY;
        }
        let rm = recv.0 | recv.1;
        if cs.reset_p & 1 != 0 { self.cur.reset_p |= rm; }
        if cs.mut_p & 1 != 0 {
            self.cur.mut_p |= rm;
            self.cur.glob_mut |= recv_global;
            if rm & 1 != 0 {
                if let Expr::Field { base, .. } = ce { self.mark_self_mut(*base); }
                else { self.cur.mut_self_fmask |= if cs.mut_self_fmask != 0 { cs.mut_self_fmask } else { 1 << 63 }; }
            }
            if rm & 2 != 0 {
                if let Expr::Field { base, .. } = ce { self.mark_param0_mut(*base); }
                else { self.cur.mut_p0_fmask |= 1 << 63; }
            }
        }
        if cs.scalar_mut & 1 != 0 {
            self.cur.scalar_mut |= rm; self.cur.glob_mut |= recv_global;
            if rm & 1 != 0 {
                if let Expr::Field { base, .. } = ce {
                    if self.receiver_ident(*base) { self.cur.scalar_self_fmask |= cs.scalar_self_fmask; }
                    else { self.mark_self_scalar(*base); }
                } else { self.cur.scalar_self_fmask |= cs.scalar_self_fmask; }
            }
        }
        if cs.close_p & 1 != 0 {
            if recv_param { self.cur.close_p |= rm; }
            self.cur.mut_p |= rm;
            self.cur.glob_mut |= recv_global;
            if rm & 1 != 0 {
                if let Expr::Field { base, .. } = ce { self.mark_self_mut(*base); }
                else { self.cur.mut_self_fmask |= 1 << 63; }
            }
            if rm & 2 != 0 {
                if let Expr::Field { base, .. } = ce { self.mark_param0_mut(*base); }
                else { self.cur.mut_p0_fmask |= 1 << 63; }
            }
        }
        if cs.glob_p & 1 != 0 { self.cur.glob_p |= rm; }
        let mut out = EMPTY;
        if cs.ret_b & 1 != 0 {
            let mut returned = recv;
            if recv.2 & (1 << 63) != 0 && cs.ret_self_fmask != 0 {
                returned.2 = cs.ret_self_fmask;
                returned.3 = cs.ret_self_anchor;
            } else {
                returned.3 = 0;
                if cs.ret_self_anchor != 0 && let Expr::Field { base, .. } = ce {
                    returned = self.anchor_receiver(*base, returned, matches!(self.c.types.get(self.c.ty_of(*base)), Ty::Ptr { .. }));
                }
            }
            out = join(out, returned);
        }
        if cs.ret_a & 1 != 0 { out.1 |= rm; }
        let edges = call_store_edges(self.c, self.sum, id.0).to_vec();
        let mut actuals = Vec::with_capacity(if !edges.is_empty() { actual_args(self.c, id.0).len() } else { 0 });
        for (i, a) in actual_args(self.c, id.0).enumerate() {
            let expected = super::super::args::parameter_ty(self.c, id.0, a.param);
            let m = self.payload(a.expr, expected);
            let pi = a.param.unwrap_or(i);
            let slot = pi + 1;
            let b = super::super::ir::slot_bit(slot);
            let global = self.global_root(a.expr);
            if cs.reset_p & b != 0 { self.cur.reset_p |= m.0 | m.1; }
            if cs.mut_p & b != 0 {
                self.cur.mut_p |= m.0 | m.1;
                self.cur.glob_mut |= global;
                if (m.0 | m.1) & 1 != 0 { self.mark_self_mut(a.expr); }
                if (m.0 | m.1) & 2 != 0 {
                    if pi == 0 && self.param0_ident(a.expr) && cs.mut_p0_fmask != 0 { self.cur.mut_p0_fmask |= cs.mut_p0_fmask; }
                    else { self.mark_param0_mut(a.expr); }
                }
            }
            if cs.scalar_mut & b != 0 {
                self.cur.scalar_mut |= m.0 | m.1; self.cur.glob_mut |= global;
                if (m.0 | m.1) & 1 != 0 { self.mark_self_scalar(a.expr); }
            }
            if cs.close_p & b != 0 {
                if self.direct_param(a.expr) { self.cur.close_p |= m.0 | m.1; }
                self.cur.mut_p |= m.0 | m.1;
                self.cur.glob_mut |= global;
                if (m.0 | m.1) & 1 != 0 { self.mark_self_mut(a.expr); }
                if (m.0 | m.1) & 2 != 0 { self.mark_param0_mut(a.expr); }
            }
            if cs.glob_p & b != 0 || (cs.glob_all && slot >= 63) { self.global_escape(m); }
            if cs.ret_b & b != 0 || (cs.ret_all && slot >= 63) {
                let mut returned = m;
                if pi == 0 && self.param0_ident(a.expr) && cs.ret_p0_fmask != 0 { returned.4 = cs.ret_p0_fmask; }
                out = join(out, returned);
            }
            if cs.ret_a & b != 0 { out.1 |= m.0 | m.1; }
            if !edges.is_empty() { actuals.push((slot, m, global, a.expr)); }
        }
        if !edges.is_empty() {
            let slot = |wanted: u8| {
                if wanted == 0 { return (recv, recv_global, match ce { Expr::Field { base, .. } => Some(*base), _ => None }) }
                actuals.iter().filter(|(slot, ..)| *slot == wanted as usize || (wanted == 63 && *slot >= 63))
                    .fold((EMPTY, 0, None), |(m, g, _), (_, value, global, expr)| (join(m, *value), g | *global, Some(*expr)))
            };
            for edge in edges {
                let (dst, global, expression) = slot(edge.dst_slot);
                let (mut src, _, source) = slot(edge.src_slot);
                if edge.arena_src { src.1 |= src.0; src.0 = 0; }
                if global != 0 { self.global_escape(src); }
                self.add_store_edges(dst, src, expression, edge.dst_path, source.map(|id| (id, edge.src_path, edge.borrow_src)));
            }
        }
        out
    }
}
