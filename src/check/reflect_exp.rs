use super::collect::Checker;
use super::reflect::{CtVal, ExpCtx, FieldBind, Member, depth0_ctrl, stmts_need_reflect};
use super::*;

const MAX_RF_NODES: u32 = 16384;
struct RfLim { left: u32, hit: bool }

fn set_bool(arena: &mut Arena, name: String, val: bool, span: Span) -> StmtId {
    let t = arena.expr(Expr::Ident(name), span);
    let v = arena.expr(Expr::Bool(val), span);
    arena.stmt(Stmt::Assign { target: t, op: AssignOp::Set, value: v }, span)
}

fn wrap_scope(arena: &mut Arena, body: Vec<StmtId>, span: Span) -> StmtId {
    let z = arena.expr(Expr::Int(0), span);
    arena.stmt(Stmt::Match { scrut: z, arms: vec![MatchArm { pat: Pattern::Wild, body, span }] }, span)
}

fn block_diverges(arena: &Arena, body: &[StmtId]) -> bool {
    body.last().is_some_and(|&s| matches!(arena.get_stmt(s).0, Stmt::Break | Stmt::Continue | Stmt::Return(_) | Stmt::Fail(_)))
}

fn is_comptime_err_stmt(arena: &Arena, sid: StmtId, ec: &ExpCtx) -> bool {
    if ec.ce_shadowed || ec.in_scope("comptime_error") || ec.find_field("comptime_error").is_some() || ec.find_idx("comptime_error").is_some() {
        return false;
    }
    match arena.get_stmt(sid).0 {
        Stmt::Expr(e) => matches!(arena.get_expr(*e).0, Expr::Call { callee, type_args, .. } if type_args.is_empty() && matches!(arena.get_expr(*callee).0, Expr::Ident(n) if n == "comptime_error")),
        Stmt::Match { arms, .. } if arms.len() == 1 && matches!(arms[0].pat, Pattern::Wild) =>
            arms[0].body.last().is_some_and(|&s| is_comptime_err_stmt(arena, s, ec)),
        _ => false,
    }
}

fn block_stops_comptime(arena: &Arena, body: &[StmtId], ec: &ExpCtx) -> bool {
    body.last().is_some_and(|&s| is_comptime_err_stmt(arena, s, ec))
}

impl Checker<'_> {
    fn rf_tick(&mut self, lim: &mut RfLim, span: Span) -> bool {
        if lim.hit { return false; }
        if lim.left == 0 {
            lim.hit = true;
            self.diags.error("E020", span, "compile-time reflection expansion limit exceeded");
            return false;
        }
        lim.left -= 1;
        true
    }

    pub(super) fn maybe_expand_reflect(&mut self, arena: &mut Arena, fi: usize) {
        if !self.expanded_reflect.insert(fi) { return; }
        let (fid, mi) = (self.fn_bodies[fi].0, self.fn_bodies[fi].1);
        if self.drops.helpers.contains_key(&fid) { return; }
        // Ordinary fields such as node.kind must not cause a copy of the entire function.
        let subst = self.fn_type_subst.get(&fid).cloned().unwrap_or_default();
        let is_type = |base| self.is_const_type_node(arena, mi, base, &subst);
        if !stmts_need_reflect(arena, &self.fn_bodies[fi].4, &is_type) { return; }
        let body = std::mem::take(&mut self.fn_bodies[fi].4);
        let mut scope = Vec::new();
        if self.fns[fid.0 as usize].recv.is_some() || self.fns[fid.0 as usize].recv_enum.is_some() { scope.push("self".into()); }
        for (pn, _, _) in &self.fns[fid.0 as usize].params { scope.push(pn.clone()); }
        if let Some(cs) = self.fn_captures.get(&fid) { for (cn, _, _) in cs { scope.push(cn.to_string()); } }
        let ce_shadowed = self.comptime_err_shadowed(fid, mi, &subst);
        let mut ec = ExpCtx { mi, subst: &subst, scope, fenv: Vec::new(), brk_flag: None, gen_id: 0, ce_shadowed };
        let mut lim = RfLim { left: MAX_RF_NODES, hit: false };
        let expanded = self.rf_expand_stmts(arena, &body, &mut ec, &mut lim);
        self.fn_bodies[fi].4 = if lim.hit { Vec::new() } else { expanded };
        self.expr_ty.resize(arena.exprs.len(), super::fx::NO_TY);
        self.expr_has_err.resize(arena.exprs.len(), false);
    }

    fn rf_expand_stmts(&mut self, arena: &mut Arena, stmts: &[StmtId], ec: &mut ExpCtx, lim: &mut RfLim) -> Vec<StmtId> {
        if lim.hit { return Vec::new(); }
        let mark = ec.scope.len();
        let mut out = Vec::with_capacity(stmts.len());
        for &sid in stmts {
            if lim.hit || self.rf_expand_stmt(arena, sid, ec, lim, &mut out) { break; }
        }
        ec.scope.truncate(mark);
        out
    }

    fn rf_try_diverge_expr(&mut self, arena: &mut Arena, id: ExprId, ec: &mut ExpCtx, lim: &mut RfLim) -> Option<Vec<StmtId>> {
        match arena.get_expr(id).0.clone() {
            Expr::IfExpr { cond_bind, cond, then_body, elifs, else_body } => {
                let (live, fallback) = self.rf_simplify_if(arena, cond_bind, cond, then_body, elifs, else_body, ec);
                (live.is_empty() && (block_diverges(arena, &fallback) || block_stops_comptime(arena, &fallback, ec))).then(|| self.rf_expand_stmts(arena, &fallback, ec, lim))
            }
            Expr::MatchExpr { scrut, arms } => {
                let (cv, true) = self.rf_eval_ct(arena, scrut, ec)? else { return None };
                let picked = self.rf_prune_match(ec.mi, &cv, &arms)?;
                (block_diverges(arena, &picked) || block_stops_comptime(arena, &picked, ec)).then(|| self.rf_expand_stmts(arena, &picked, ec, lim))
            }
            _ => None,
        }
    }

    fn rf_expand_stmt(&mut self, arena: &mut Arena, sid: StmtId, ec: &mut ExpCtx, lim: &mut RfLim, out: &mut Vec<StmtId>) -> bool {
        let (st, span) = (arena.get_stmt(sid).0.clone(), arena.get_stmt(sid).1);
        let payload = arena.fail_payloads.get(&sid).copied().map(|e| self.rf_expand_expr(arena, e, ec, lim));
        if !self.rf_tick(lim, span) { return true; }
        match st {
            Stmt::ForIter { idx_var, var, iter, filter, invs, body } => {
                if let Expr::Field { base, name } = arena.get_expr(iter).0.clone() && matches!(name.as_str(), "fields" | "variants")
                    && let Some(tty) = self.rf_eval_type(arena, base, ec, true)
                {
                    if tty == self.types.error || name == "fields" && !self.require_value_layout(tty, arena.get_expr(iter).1, true) { return false; }
                    let count = match *self.types.get(tty) {
                        Ty::Struct(s) if name == "fields" && self.types.source_record(tty).is_some() => {
                            let sid = s.0 as usize;
                            if self.types.structs[sid].fields.is_empty() { self.step_mono_types_from(arena, 0, 0, false); }
                            self.types.structs[sid].fields.len()
                        }
                        Ty::Enum(e) if name == "variants" => {
                            let eid = e.0 as usize;
                            if self.types.enums[eid].variants.is_empty() { self.step_mono_types_from(arena, 0, 0, false); }
                            self.types.enums[eid].variants.len()
                        }
                        _ => 0,
                    };
                    let (has_brk, has_cont) = depth0_ctrl(arena, &body);
                    let need_iter_loop = has_cont || !invs.is_empty();
                    let brk_nm = (has_brk && need_iter_loop).then(|| ec.fresh("__rfb$"));
                    if let Some(bn) = &brk_nm { out.push(set_bool(arena, bn.clone(), false, span)); }
                    if count == 0 && !invs.is_empty() {
                        let invs2: Vec<ExprId> = invs.iter().map(|&e| self.rf_expand_expr(arena, e, ec, lim)).collect();
                        let cf = arena.expr(Expr::Bool(false), span);
                        let wf = arena.expr(Expr::Bool(false), span);
                        let wh = arena.stmt(Stmt::While { bind: None, cond: wf, invs: invs2, body: Vec::new() }, span);
                        out.push(arena.stmt(Stmt::If { cond_bind: None, cond: cf, then_body: vec![wh], elifs: Vec::new(), else_body: Vec::new() }, span));
                    }
                    let saved_brk = std::mem::replace(&mut ec.brk_flag, brk_nm.clone());
                    let mut iters = Vec::new();
                    for fi in 0..count {
                        if !self.rf_tick(lim, span) { break; }
                        let (fname, member) = match *self.types.get(tty) {
                            Ty::Struct(s) => {
                                let f = &self.types.structs[s.0 as usize].fields[fi];
                                (f.name.clone(), Member::Field { ty: f.ty, offset: f.offset })
                            }
                            Ty::Enum(e) => {
                                let v = &self.types.enums[e.0 as usize].variants[fi];
                                (v.name.clone(), Member::Variant { ty: tty, fields: v.fields.len() as u64 })
                            }
                            _ => unreachable!(),
                        };
                        ec.fenv.push(FieldBind { var: var.clone(), idx_var: idx_var.clone(), fname, member, fidx: fi as u64, scope_len: ec.scope.len() });
                        let invs2: Vec<ExprId> = invs.iter().map(|&e| self.rf_expand_expr(arena, e, ec, lim)).collect();
                        let (mut skip, mut rt_flt) = (false, None);
                        if let Some(fl) = filter {
                            match self.rf_eval_ct(arena, fl, ec) {
                                Some((CtVal::Bool(false), true)) => skip = true,
                                Some((CtVal::Bool(true), true)) => {}
                                _ => rt_flt = Some(self.rf_expand_expr(arena, fl, ec, lim)),
                            }
                        }
                        if !skip || !invs2.is_empty() {
                            let mut eb = if skip { Vec::new() } else { self.rf_expand_stmts(arena, &body, ec, lim) };
                            if lim.hit { ec.fenv.pop(); break; }
                            let mut wrapped = if need_iter_loop {
                                let cn = ec.fresh("__rfc$");
                                let set_t = set_bool(arena, cn.clone(), true, span);
                                let set_f = set_bool(arena, cn.clone(), false, span);
                                let mut wb = Vec::with_capacity(eb.len() + 1);
                                wb.push(set_f);
                                if let Some(fl) = rt_flt.take() {
                                    wb.push(arena.stmt(Stmt::If { cond_bind: None, cond: fl, then_body: eb, elifs: Vec::new(), else_body: Vec::new() }, span));
                                } else { wb.append(&mut eb); }
                                let cc = arena.expr(Expr::Ident(cn), span);
                                let wh = arena.stmt(Stmt::While { bind: None, cond: cc, invs: invs2, body: wb }, span);
                                vec![set_t, wh]
                            } else if let Some(fl) = rt_flt.take() {
                                vec![arena.stmt(Stmt::If { cond_bind: None, cond: fl, then_body: eb, elifs: Vec::new(), else_body: Vec::new() }, span)]
                            } else {
                                vec![wrap_scope(arena, eb, span)]
                            };
                            if let Some(bn) = &brk_nm {
                                let bi = arena.expr(Expr::Ident(bn.clone()), span);
                                let nc = arena.expr(Expr::Unary { op: UnOp::Not, inner: bi }, span);
                                wrapped = vec![arena.stmt(Stmt::If { cond_bind: None, cond: nc, then_body: wrapped, elifs: Vec::new(), else_body: Vec::new() }, span)];
                            }
                            iters.extend(wrapped);
                        }
                        ec.fenv.pop();
                    }
                    ec.brk_flag = saved_brk;
                    if lim.hit { return true; }
                    if has_brk && !need_iter_loop && !iters.is_empty() {
                        iters.push(arena.stmt(Stmt::Break, span));
                        let cond = arena.expr(Expr::Bool(true), span);
                        out.push(arena.stmt(Stmt::While { bind: None, cond, invs: Vec::new(), body: iters }, span));
                    } else { out.extend(iters); }
                    return false;
                }
                let iter2 = self.rf_expand_expr(arena, iter, ec, lim);
                let mark = ec.scope.len();
                if let Some(iv) = &idx_var { ec.scope.push(iv.clone()); }
                ec.scope.push(var.clone());
                let f2 = filter.map(|e| self.rf_expand_expr(arena, e, ec, lim));
                let saved_brk = ec.brk_flag.take();
                let invs2 = invs.iter().map(|&e| self.rf_expand_expr(arena, e, ec, lim)).collect();
                let b2 = self.rf_expand_stmts(arena, &body, ec, lim);
                ec.brk_flag = saved_brk; ec.scope.truncate(mark);
                out.push(arena.stmt(Stmt::ForIter { idx_var, var, iter: iter2, filter: f2, invs: invs2, body: b2 }, span));
            }
            Stmt::If { cond_bind, cond, then_body, elifs, else_body } => {
                let (live, fallback) = self.rf_simplify_if(arena, cond_bind, cond, then_body, elifs, else_body, ec);
                if live.is_empty() {
                    if !fallback.is_empty() {
                        let eb = self.rf_expand_stmts(arena, &fallback, ec, lim);
                        if !eb.is_empty() {
                            let stop = block_stops_comptime(arena, &eb, ec);
                            out.push(wrap_scope(arena, eb, span));
                            if stop { return true; }
                        }
                    }
                    return false;
                }
                let mut it = live.into_iter();
                let (b0, c0, tb0) = it.next().unwrap();
                let c2 = self.rf_expand_expr(arena, c0, ec, lim);
                let tb = self.rf_expand_bound_block(arena, &b0, &tb0, ec, lim);
                let els = it.map(|(eb, ecnd, ebdy)| {
                    let ec2 = self.rf_expand_expr(arena, ecnd, ec, lim);
                    let eb2 = self.rf_expand_bound_block(arena, &eb, &ebdy, ec, lim);
                    (eb, ec2, eb2)
                }).collect();
                let else2 = self.rf_expand_stmts(arena, &fallback, ec, lim);
                out.push(arena.stmt(Stmt::If { cond_bind: b0, cond: c2, then_body: tb, elifs: els, else_body: else2 }, span));
            }
            Stmt::Match { scrut, arms } => {
                if let Some((cv, true)) = self.rf_eval_ct(arena, scrut, ec)
                    && let Some(arm_body) = self.rf_prune_match(ec.mi, &cv, &arms)
                {
                    if !arm_body.is_empty() {
                        let eb = self.rf_expand_stmts(arena, &arm_body, ec, lim);
                        if !eb.is_empty() {
                            let stop = block_stops_comptime(arena, &eb, ec);
                            out.push(wrap_scope(arena, eb, span));
                            if stop { return true; }
                        }
                    }
                    return false;
                }
                let s2 = self.rf_expand_expr(arena, scrut, ec, lim);
                let arms2 = arms.into_iter().map(|a| {
                    let mark = ec.scope.len(); Self::rf_bind_pat(&a.pat, &mut ec.scope);
                    let b = self.rf_expand_stmts(arena, &a.body, ec, lim); ec.scope.truncate(mark);
                    MatchArm { pat: a.pat, body: b, span: a.span }
                }).collect();
                out.push(arena.stmt(Stmt::Match { scrut: s2, arms: arms2 }, span));
            }
            Stmt::Break if ec.brk_flag.is_some() => {
                let bn = ec.brk_flag.clone().unwrap();
                out.push(set_bool(arena, bn, true, span));
                out.push(arena.stmt(Stmt::Break, span));
            }
            Stmt::Guard { cond, action: GuardAction::Break } if ec.brk_flag.is_some() => {
                let bn = ec.brk_flag.clone().unwrap();
                let c2 = self.rf_expand_expr(arena, cond, ec, lim);
                let nc = arena.expr(Expr::Unary { op: UnOp::Not, inner: c2 }, span);
                let set_b = set_bool(arena, bn, true, span);
                let brk = arena.stmt(Stmt::Break, span);
                out.push(arena.stmt(Stmt::If { cond_bind: None, cond: nc, then_body: vec![set_b, brk], elifs: Vec::new(), else_body: Vec::new() }, span));
            }
            Stmt::Assign { target, op, value } => {
                if op == AssignOp::Set && let Some(eb) = self.rf_try_diverge_expr(arena, value, ec, lim) {
                    out.push(wrap_scope(arena, eb, span));
                    return true;
                }
                let v2 = self.rf_expand_expr(arena, value, ec, lim);
                let t2 = self.rf_expand_expr(arena, target, ec, lim);
                if op == AssignOp::Set && let Expr::Ident(n) = arena.get_expr(t2).0.clone() && !ec.in_scope(&n) { ec.scope.push(n); }
                out.push(arena.stmt(Stmt::Assign { target: t2, op, value: v2 }, span));
            }
            Stmt::IncDec { target, inc } => { let t2 = self.rf_expand_expr(arena, target, ec, lim); out.push(arena.stmt(Stmt::IncDec { target: t2, inc }, span)); }
            Stmt::DeclVar { name, ty, value } => {
                if let Some(v) = value && let Some(eb) = self.rf_try_diverge_expr(arena, v, ec, lim) {
                    out.push(wrap_scope(arena, eb, span));
                    return true;
                }
                let ty2 = ty.map(|t| self.rf_expand_te(&t, ec));
                let v2 = value.map(|e| self.rf_expand_expr(arena, e, ec, lim));
                ec.scope.push(name.clone());
                out.push(arena.stmt(Stmt::DeclVar { name, ty: ty2, value: v2 }, span));
            }
            Stmt::Expr(e) => {
                if let Some(eb) = self.rf_try_diverge_expr(arena, e, ec, lim) {
                    out.push(wrap_scope(arena, eb, span));
                    return true;
                }
                let e2 = self.rf_expand_expr(arena, e, ec, lim);
                let nsid = arena.stmt(Stmt::Expr(e2), span);
                out.push(nsid);
                if is_comptime_err_stmt(arena, nsid, ec) { return true; }
            }
            Stmt::Return(v) => { let v2 = v.map(|e| self.rf_expand_expr(arena, e, ec, lim)); out.push(arena.stmt(Stmt::Return(v2), span)); }
            Stmt::Fail(tag) => { let n = arena.stmt(Stmt::Fail(tag), span); if let Some(e) = payload { arena.fail_payloads.insert(n, e); } out.push(n); }
            Stmt::Guard { cond, action } => {
                let c2 = self.rf_expand_expr(arena, cond, ec, lim);
                let a2 = match action { GuardAction::Return(v) => GuardAction::Return(v.map(|e| self.rf_expand_expr(arena, e, ec, lim))), x => x };
                let n = arena.stmt(Stmt::Guard { cond: c2, action: a2 }, span); if let Some(e) = payload { arena.fail_payloads.insert(n, e); } out.push(n);
            }
            Stmt::Break => out.push(arena.stmt(Stmt::Break, span)),
            Stmt::Continue => out.push(arena.stmt(Stmt::Continue, span)),
            Stmt::While { bind, cond, invs, body } => {
                let c2 = self.rf_expand_expr(arena, cond, ec, lim);
                let invs2 = invs.iter().map(|&e| self.rf_expand_expr(arena, e, ec, lim)).collect();
                let saved_brk = ec.brk_flag.take();
                let b2 = self.rf_expand_bound_block(arena, &bind, &body, ec, lim);
                ec.brk_flag = saved_brk;
                out.push(arena.stmt(Stmt::While { bind, cond: c2, invs: invs2, body: b2 }, span));
            }
            Stmt::ForRange { var, start, end, inclusive, filter, invs, body } => {
                let s2 = self.rf_expand_expr(arena, start, ec, lim);
                let e2 = self.rf_expand_expr(arena, end, ec, lim);
                let mark = ec.scope.len(); ec.scope.push(var.clone());
                let filter = filter.map(|e| self.rf_expand_expr(arena, e, ec, lim));
                let saved_brk = ec.brk_flag.take();
                let invs2 = invs.iter().map(|&e| self.rf_expand_expr(arena, e, ec, lim)).collect();
                let b2 = self.rf_expand_stmts(arena, &body, ec, lim);
                ec.brk_flag = saved_brk; ec.scope.truncate(mark);
                out.push(arena.stmt(Stmt::ForRange {
                    var, start: s2, end: e2, inclusive, filter, invs: invs2, body: b2,
                }, span));
            }
            Stmt::Defer(b) => { let saved = ec.brk_flag.take(); let b2 = self.rf_expand_stmts(arena, &b, ec, lim); ec.brk_flag = saved; out.push(arena.stmt(Stmt::Defer(b2), span)); }
            Stmt::Trust { is_arena, body } => { let b2 = self.rf_expand_stmts(arena, &body, ec, lim); out.push(arena.stmt(Stmt::Trust { is_arena, body: b2 }, span)); }
            Stmt::With(e) => { let e2 = self.rf_expand_expr(arena, e, ec, lim); out.push(arena.stmt(Stmt::With(e2), span)); }
            Stmt::UseBind { name, value } => { let v2 = self.rf_expand_expr(arena, value, ec, lim); ec.scope.push(name.clone()); out.push(arena.stmt(Stmt::UseBind { name, value: v2 }, span)); }
            Stmt::Unpack { names, value, shadow } => { let v2 = self.rf_expand_expr(arena, value, ec, lim); for n in &names { ec.scope.push(n.clone()); } out.push(arena.stmt(Stmt::Unpack { names, value: v2, shadow }, span)); }
        }
        false
    }

    fn rf_expand_bound_block(&mut self, arena: &mut Arena, bind: &Option<String>, body: &[StmtId], ec: &mut ExpCtx, lim: &mut RfLim) -> Vec<StmtId> {
        let mark = ec.scope.len();
        if let Some(b) = bind { ec.scope.push(b.clone()); }
        let res = self.rf_expand_stmts(arena, body, ec, lim);
        ec.scope.truncate(mark);
        res
    }

    fn rf_bind_pat(pat: &Pattern, scope: &mut Vec<String>) {
        match pat {
            Pattern::Variant { binds, .. } => for b in binds { if b != "_" { scope.push(b.clone()); } },
            Pattern::Or(ps) => if let Some(first) = ps.first() { Self::rf_bind_pat(first, scope); },
            _ => {}
        }
    }

    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn rf_simplify_if(&mut self, arena: &Arena, cb: Option<String>, cond: ExprId, tb: Vec<StmtId>, elifs: Vec<(Option<String>, ExprId, Vec<StmtId>)>, eb: Vec<StmtId>, ec: &ExpCtx) -> (Vec<(Option<String>, ExprId, Vec<StmtId>)>, Vec<StmtId>) {
        let mut live = Vec::new();
        let mut fallback = eb;
        for (bind, c, body) in std::iter::once((cb, cond, tb)).chain(elifs) {
            if bind.is_none() && let Some((CtVal::Bool(b), true)) = self.rf_eval_ct(arena, c, ec) {
                if b { fallback = body; break; }
                continue;
            }
            live.push((bind, c, body));
        }
        (live, fallback)
    }

    fn rf_prune_match(&self, mi: usize, cv: &CtVal, arms: &[MatchArm]) -> Option<Vec<StmtId>> {
        for a in arms { if self.rf_match_pat(mi, cv, &a.pat)? { return Some(a.body.clone()); } }
        Some(Vec::new())
    }

    fn rf_block_to_expr(&mut self, arena: &mut Arena, body: &[StmtId], ec: &mut ExpCtx, lim: &mut RfLim, span: Span) -> ExprId {
        let eb = self.rf_expand_stmts(arena, body, ec, lim);
        if eb.len() == 1 && let Stmt::Expr(e) = *arena.get_stmt(eb[0]).0 { return e; }
        let z = arena.expr(Expr::Int(0), span);
        arena.expr(Expr::MatchExpr { scrut: z, arms: vec![MatchArm { pat: Pattern::Wild, body: eb, span }] }, span)
    }

    fn rf_expand_expr(&mut self, arena: &mut Arena, id: ExprId, ec: &mut ExpCtx, lim: &mut RfLim) -> ExprId {
        let (e, span) = (arena.get_expr(id).0.clone(), arena.get_expr(id).1);
        if !self.rf_tick(lim, span) { return arena.expr(Expr::Int(0), span); }
        let ne = match e {
            Expr::Ident(n) => {
                if let Some(idx) = ec.find_idx(&n) { Expr::Int(idx) }
                else if let Some(fb) = ec.find_field(&n) {
                    self.diags.error("E116", span, format!("reflection {} variable '{n}' cannot be used as a runtime value", fb.kind()));
                    Expr::Int(0)
                } else { Expr::Ident(n) }
            }
            Expr::Field { base, name } => {
                if let Expr::Ident(fv) = arena.get_expr(base).0.clone() && let Some(fb) = ec.find_field(&fv).cloned() {
                    if name == "name" { return arena.expr(Expr::Str(fb.fname.into_bytes()), span); }
                    if let Some(n) = self.member_number(&fb, &name) { return arena.expr(Expr::Int(n), span); }
                    if name == "type" && let Member::Field { ty, .. } = fb.member {
                        return arena.expr(Expr::Ident(format!("__rf${}", ty.0)), span);
                    }
                    if name == "value" && let Member::Variant { ty, fields } = fb.member {
                        if fields != 0 {
                            self.diags.error("E116", span, format!("variant '{}' needs a payload, filter with 'if v.field_count==0'", fb.fname));
                            return arena.expr(Expr::Int(0), span);
                        }
                        let base = arena.expr(Expr::Ident(format!("__rv${}", ty.0)), span);
                        return arena.expr(Expr::Field { base, name: fb.fname }, span);
                    }
                    self.diags.error("E109", span, format!("reflection {} has no property '{name}'", fb.kind()));
                    return arena.expr(Expr::Int(0), span);
                }
                Expr::Field { base: self.rf_expand_expr(arena, base, ec, lim), name }
            }
            Expr::Call { callee, type_args, args } => {
                if let Expr::Field { base, name } = arena.get_expr(callee).0.clone()
                    && let Expr::Ident(fv) = arena.get_expr(base).0.clone()
                    && let Some(fb) = ec.find_field(&fv).cloned()
                    && (name == "get" || name == "ptr")
                {
                    if matches!(fb.member, Member::Variant { .. }) { return self.rf_expand_expr(arena, callee, ec, lim); }
                    if args.len() != 1 || args[0].name.is_some() || !type_args.is_empty() {
                        self.diags.error("E111", span, format!("reflection 'f.{name}' expects 1 positional argument"));
                        return arena.expr(Expr::Int(0), span);
                    }
                    let v = self.rf_expand_expr(arena, args[0].value, ec, lim);
                    let fld = arena.expr(Expr::Field { base: v, name: fb.fname }, span);
                    return if name == "ptr" { arena.expr(Expr::AddrOf(fld), span) } else { fld };
                }
                let c2 = self.rf_expand_expr(arena, callee, ec, lim);
                let tas = type_args.iter().map(|t| self.rf_expand_te(t, ec)).collect();
                let args2 = args.into_iter().map(|a| CallArg { name: a.name, value: self.rf_expand_expr(arena, a.value, ec, lim) }).collect();
                Expr::Call { callee: c2, type_args: tas, args: args2 }
            }
            Expr::IfExpr { cond_bind, cond, then_body, elifs, else_body } => {
                let (live, fallback) = self.rf_simplify_if(arena, cond_bind, cond, then_body, elifs, else_body, ec);
                if live.is_empty() {
                    return self.rf_block_to_expr(arena, &fallback, ec, lim, span);
                }
                let mut it = live.into_iter();
                let (b0, c0, tb0) = it.next().unwrap();
                let c2 = self.rf_expand_expr(arena, c0, ec, lim);
                let tb = self.rf_expand_bound_block(arena, &b0, &tb0, ec, lim);
                let els = it.map(|(b, c, bd)| { let c3 = self.rf_expand_expr(arena, c, ec, lim); let b3 = self.rf_expand_bound_block(arena, &b, &bd, ec, lim); (b, c3, b3) }).collect();
                let eb = self.rf_expand_stmts(arena, &fallback, ec, lim);
                Expr::IfExpr { cond_bind: b0, cond: c2, then_body: tb, elifs: els, else_body: eb }
            }
            Expr::MatchExpr { scrut, arms } => {
                if let Some((cv, true)) = self.rf_eval_ct(arena, scrut, ec)
                    && let Some(picked) = self.rf_prune_match(ec.mi, &cv, &arms)
                    && !block_diverges(arena, &picked)
                {
                    return self.rf_block_to_expr(arena, &picked, ec, lim, span);
                }
                let s2 = self.rf_expand_expr(arena, scrut, ec, lim);
                let arms2 = arms.into_iter().map(|a| {
                    let mark = ec.scope.len(); Self::rf_bind_pat(&a.pat, &mut ec.scope);
                    let b = self.rf_expand_stmts(arena, &a.body, ec, lim); ec.scope.truncate(mark);
                    MatchArm { pat: a.pat, body: b, span: a.span }
                }).collect();
                Expr::MatchExpr { scrut: s2, arms: arms2 }
            }
            Expr::FStr(ps) => Expr::FStr(ps.into_iter().map(|p| match p { FPart::Lit(b) => FPart::Lit(b), FPart::Expr(e, f) => FPart::Expr(self.rf_expand_expr(arena, e, ec, lim), f) }).collect()),
            Expr::ArrayLit(es) => Expr::ArrayLit(es.into_iter().map(|x| self.rf_expand_expr(arena, x, ec, lim)).collect()),
            Expr::Unary { op, inner } => Expr::Unary { op, inner: self.rf_expand_expr(arena, inner, ec, lim) },
            Expr::Binary { op, lhs, rhs } => Expr::Binary { op, lhs: self.rf_expand_expr(arena, lhs, ec, lim), rhs: self.rf_expand_expr(arena, rhs, ec, lim) },
            Expr::ChainedCmp { vals, ops } => Expr::ChainedCmp { vals: vals.into_iter().map(|x| self.rf_expand_expr(arena, x, ec, lim)).collect(), ops },
            Expr::InList { val, items } => Expr::InList { val: self.rf_expand_expr(arena, val, ec, lim), items: items.into_iter().map(|x| self.rf_expand_expr(arena, x, ec, lim)).collect() },
            Expr::Index { base, idx, checked } => Expr::Index { base: self.rf_expand_expr(arena, base, ec, lim), idx: self.rf_expand_expr(arena, idx, ec, lim), checked },
            Expr::Slice { base, start, end } => Expr::Slice { base: self.rf_expand_expr(arena, base, ec, lim), start: start.map(|x| self.rf_expand_expr(arena, x, ec, lim)), end: end.map(|x| self.rf_expand_expr(arena, x, ec, lim)) },
            Expr::Cast { ty, inner } => Expr::Cast { ty: self.rf_expand_te(&ty, ec), inner: self.rf_expand_expr(arena, inner, ec, lim) },
            Expr::StructLit { ty, fields } => Expr::StructLit { ty: ty.map(|t| self.rf_expand_te(&t, ec)), fields: fields.into_iter().map(|f| LitField { value: self.rf_expand_expr(arena, f.value, ec, lim), ..f }).collect() },
            Expr::Trust { is_arena, body } => Expr::Trust { is_arena, body: self.rf_expand_stmts(arena, &body, ec, lim) },
            Expr::Try(x) => Expr::Try(self.rf_expand_expr(arena, x, ec, lim)),
            Expr::Catch { inner, arms, propagate } => Expr::Catch { inner: self.rf_expand_expr(arena, inner, ec, lim), arms: arms.into_iter().map(|a| CatchArm { tags: a.tags, is_payload: a.is_payload, bind: a.bind, body: self.rf_expand_stmts(arena, &a.body, ec, lim) }).collect(), propagate },
            Expr::Coalesce { lhs, rhs } => Expr::Coalesce { lhs: self.rf_expand_expr(arena, lhs, ec, lim), rhs: self.rf_expand_expr(arena, rhs, ec, lim) },
            Expr::AddrOf(x) => Expr::AddrOf(self.rf_expand_expr(arena, x, ec, lim)),
            Expr::Deref(x) => Expr::Deref(self.rf_expand_expr(arena, x, ec, lim)),
            Expr::GenericRef { base, type_args } => Expr::GenericRef { base: self.rf_expand_expr(arena, base, ec, lim), type_args: type_args.iter().map(|t| self.rf_expand_te(t, ec)).collect() },
            Expr::Lambda { params, body, move_captures } => {
                let mark = ec.scope.len();
                let ps: Vec<LambdaParam> = params.into_iter().map(|p| { ec.scope.push(p.name.clone()); LambdaParam { name: p.name, ty: p.ty.map(|t| self.rf_expand_te(&t, ec)), span: p.span } }).collect();
                let saved = ec.brk_flag.take();
                let b2 = self.rf_expand_stmts(arena, &body, ec, lim);
                ec.brk_flag = saved; ec.scope.truncate(mark);
                Expr::Lambda { params: ps, body: b2, move_captures }
            }
            lit => lit,
        };
        arena.expr(ne, span)
    }
}
