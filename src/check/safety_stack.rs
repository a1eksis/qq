//! Static worst-case stack usage bound check (`--stack-limit N`, `E136`).
//!
//! Frame formula (bytes, deterministic, matches `selfhost`):
//!   `frame(f) = align_up(16 + locals + temps + srets + big_ret + spilled_params, 16)`
//! - `16` = saved FP/LR pair; `locals` = aligned cursor sum over all non-void local bindings
//!   (`DeclVar`, first-assign `Assign`, `UseBind`, `ForRange`, `ForIter` var + `idx_var`,
//!   `If`/`Elif`/`While` bindings, by-value `With`, and `Match` `Pattern::Variant` payload binds);
//! - `temps` = non-scalar `StructLit`, `ArrayLit`, `EnumConstruct`, `None`, `IfExpr`/`MatchExpr`/`Catch`/`Trust`/`Coalesce`,
//!   `?T` coercion slots (whenever `from != to` and `to` is `?T`), `16B` per `Str`/`Slice` header, and discarded `_ = expr` values;
//! - `srets` = per-call-site `size(ret)` for all non-scalar calls (`!is_scalar`, matching `fn_uses_sret`);
//! - `big_ret` = `size(ret)` if non-scalar (`!is_scalar`), else `0`;
//! - `spilled_params` = aligned sum of non-void params that are non-scalar (`!is_scalar`), have slot
//!   index `>= 8` (after implicit `self` at slot `0`), or have their address taken (`&p`/`&p.f`/`&p[i]`).
//!
//! Includes contracts, `use`, `drop_val`, their cleanup callees, and global initializers
//! (`__qq_init`). Other builtins and `extern` calls contribute zero. Cycles and indirect calls emit `E136`.

use super::collect::Checker;
use super::fx::*;
use super::*;

#[derive(Default)]
struct FnInfo {
    cur: u64, ret_ty: TyId, callees: Vec<FnId>, seen_c: FxSet<FnId>,
    addr_taken: FxSet<String>, scopes: Vec<FxSet<String>>, indirect: Option<Span>,
}

impl FnInfo {
    fn in_scope(&self, n: &str) -> bool { self.scopes.iter().rev().any(|s| s.contains(n)) }
    fn def(&mut self, n: &str) { if n != "_" && let Some(t) = self.scopes.last_mut() { t.insert(n.to_string()); } }
}

struct DfsFrame { u: FnId, ci: usize, unb: bool, max_sub: u64, best_c: Option<FnId> }
impl DfsFrame {
    fn fold(&mut self, c: FnId, res: Option<u64>) {
        match res {
            None => self.unb = true,
            Some(v) if self.best_c.is_none() || v > self.max_sub => { self.max_sub = v; self.best_c = Some(c); }
            Some(_) => {}
        }
    }
}

struct Dfs<'a> {
    info: &'a [FnInfo], frames: &'a [u64], limit: u64, color: Vec<u8>,
    memo: Vec<Option<Option<u64>>>, next: Vec<Option<FnId>>,
    rep_cyc: FxSet<FnId>, rep_ind: FxSet<FnId>,
}

impl Checker<'_> {
    pub(super) fn check_stack_limit(&mut self, arena: &Arena) {
        let Some(limit) = self.stack_limit else { return };
        let nf = self.fns.len();
        let mut info: Vec<FnInfo> = (0..nf).map(|_| FnInfo { cur: 16, ret_ty: NO_TY, ..Default::default() }).collect();
        for (fid, _, reqs, ens, body) in &self.fn_bodies {
            let fi = fid.0 as usize;
            let mut root_s = FxSet::default();
            if self.fns[fi].recv.is_some() || self.fns[fi].recv_enum.is_some() { root_s.insert("self".into()); }
            for (pn, _, _) in &self.fns[fi].params { root_s.insert(pn.clone()); }
            let mut fi_info = FnInfo { cur: 16, ret_ty: self.fns[fi].ret, scopes: vec![root_s], ..Default::default() };
            for &r in reqs { self.scan_expr_stack(arena, r, &mut fi_info); }
            self.scan_stmts_stack(arena, body, &mut fi_info);
            for &e in ens { self.scan_expr_stack(arena, e, &mut fi_info); }
            if self.drops.helpers.contains_key(&self.fns[fi].id) { fi_info.callees.extend(self.eff_callees[fi].iter().map(|&(id, _, _)| FnId(id as u32))); }
            info[fi] = fi_info;
        }
        for owner in &self.drops.implicit.owners { if let Some(m) = owner.method { info[owner.caller.0 as usize].callees.push(m); } }
        let mut frames = vec![0u64; nf];
        for fi in 0..nf {
            let (sig, mut cur) = (&self.fns[fi], info[fi].cur);
            if sig.ret != NO_TY && sig.ret != self.types.void && !self.types.is_scalar(sig.ret) { self.add_stack_slot(&mut cur, sig.ret); }
            for (slot, (pn, pt, _)) in (usize::from(sig.recv.is_some() || sig.recv_enum.is_some())..).zip(sig.params.iter()) {
                if *pt != NO_TY && (!self.types.is_scalar(*pt) || slot >= 8 || info[fi].addr_taken.contains(pn)) { self.add_stack_slot(&mut cur, *pt); }
            }
            frames[fi] = align_up(cur, 16);
        }
        let mut roots: Vec<FnId> = self.fns.iter()
            .filter(|f| !f.is_test && f.recv.is_none() && f.recv_enum.is_none() && f.name == "main").map(|f| f.id).collect();
        if roots.is_empty() { roots = self.fns.iter().filter(|f| !f.is_test && f.module == 0).map(|f| f.id).collect(); }
        let mut d = Dfs { info: &info, frames: &frames, limit, color: vec![0; nf], memo: vec![None; nf], next: vec![None; nf], rep_cyc: FxSet::default(), rep_ind: FxSet::default() };
        for r in roots {
            if let Some(tot) = self.dfs_stack(r, &mut d) && tot > limit {
                let f = &self.fns[r.0 as usize];
                self.diags.error("E136", f.span, format!("stack usage of '{}' is {tot} bytes, exceeding --stack-limit {limit} (call chain: {})", f.display_name(&self.types), self.fmt_path(r, &d.next)));
            }
        }
        let g_inits: Vec<(ExprId, Span)> = self.globals.iter().filter_map(|g| g.init.map(|e| (e, g.span))).collect();
        if !g_inits.is_empty() {
            let mut gi = FnInfo { cur: 16, scopes: vec![FxSet::default()], ..Default::default() };
            for &(e, _) in &g_inits { self.scan_expr_stack(arena, e, &mut gi); }
            let mut gf = DfsFrame { u: FnId(0), ci: 0, unb: false, max_sub: 0, best_c: None };
            if let Some(sp) = gi.indirect {
                gf.unb = true;
                self.diags.error("E136", sp, format!("unbounded stack usage: indirect call in '__qq_init' under --stack-limit {limit}"));
            }
            for &c in &gi.callees { let res = self.dfs_stack(c, &mut d); gf.fold(c, res); }
            let tot = align_up(gi.cur, 16).saturating_add(gf.max_sub);
            if !gf.unb && tot > limit {
                let ch = gf.best_c.map_or_else(|| "__qq_init".into(), |c| format!("__qq_init -> {}", self.fmt_path(c, &d.next)));
                self.diags.error("E136", g_inits[0].1, format!("stack usage of '__qq_init' is {tot} bytes, exceeding --stack-limit {limit} (call chain: {ch})"));
            }
        }
    }

    fn add_stack_slot(&self, cur: &mut u64, ty: TyId) {
        if ty == NO_TY || ty == self.types.void || ty == self.types.error { return; }
        let l = self.types.layout(ty);
        if l.size > 0 { *cur = align_up(*cur, l.align.max(1)).saturating_add(l.size); }
    }

    fn fmt_chain(&self, ids: &[FnId]) -> String {
        ids.iter().map(|id| self.fns[id.0 as usize].display_name(&self.types)).collect::<Vec<_>>().join(" -> ")
    }

    fn fmt_path(&self, start: FnId, next: &[Option<FnId>]) -> String {
        let (mut ids, mut cur) = (Vec::new(), Some(start));
        while let Some(id) = cur {
            ids.push(id);
            cur = next[id.0 as usize];
            if ids.len() > next.len() { break; }
        }
        self.fmt_chain(&ids)
    }

    fn enter_dfs(&mut self, u: FnId, d: &mut Dfs<'_>, work: &mut Vec<DfsFrame>) -> Option<Option<u64>> {
        let ui = u.0 as usize;
        if let Some(res) = d.memo[ui] { return Some(res); }
        if d.color[ui] == 1 {
            if d.rep_cyc.insert(u) {
                let pos = work.iter().position(|f| f.u == u).unwrap_or(0);
                let mut cyc: Vec<FnId> = work[pos..].iter().map(|f| f.u).collect();
                cyc.push(u);
                self.diags.error("E136", self.fns[ui].span, format!("unbounded stack usage: recursion cycle '{}' under --stack-limit {}", self.fmt_chain(&cyc), d.limit));
            }
            return Some(None);
        }
        d.color[ui] = 1;
        let mut unb = false;
        if let Some(sp) = d.info[ui].indirect {
            unb = true;
            if d.rep_ind.insert(u) {
                let nm = self.fns[ui].display_name(&self.types);
                self.diags.error("E136", sp, format!("unbounded stack usage: indirect call in '{nm}' under --stack-limit {}", d.limit));
            }
        }
        work.push(DfsFrame { u, ci: 0, unb, max_sub: 0, best_c: None });
        None
    }

    fn dfs_stack(&mut self, root: FnId, d: &mut Dfs<'_>) -> Option<u64> {
        let mut work = Vec::new();
        if let Some(res) = self.enter_dfs(root, d, &mut work) { return res; }
        let mut last = None;
        while !work.is_empty() {
            let idx = work.len() - 1;
            let (u, ci) = (work[idx].u, work[idx].ci);
            let ui = u.0 as usize;
            if ci < d.info[ui].callees.len() {
                let c = d.info[ui].callees[ci];
                work[idx].ci = ci + 1;
                if let Some(res) = self.enter_dfs(c, d, &mut work) { work[idx].fold(c, res); }
            } else {
                let done = work.pop().unwrap();
                d.color[ui] = 2;
                let res = if done.unb { None } else { d.next[ui] = done.best_c; Some(d.frames[ui].saturating_add(done.max_sub)) };
                d.memo[ui] = Some(res);
                if let Some(p) = work.last_mut() { p.fold(done.u, res); } else { last = res; }
            }
        }
        last
    }

    fn scan_block_stack(&self, arena: &Arena, stmts: &[StmtId], out: &mut FnInfo) {
        out.scopes.push(FxSet::default());
        self.scan_stmts_stack(arena, stmts, out);
        out.scopes.pop();
    }

    fn scan_stmts_stack(&self, arena: &Arena, stmts: &[StmtId], out: &mut FnInfo) {
        for &sid in stmts {
            match arena.get_stmt(sid).0 {
                Stmt::DeclVar { name, value, .. } => {
                    let vt = self.stmt_var_ty.get(&sid).copied().unwrap_or(NO_TY);
                    self.add_stack_slot(&mut out.cur, vt);
                    out.def(name);
                    if let Some(e) = value { self.add_opt_coerce(&mut out.cur, self.expr_ty[e.0 as usize], vt); self.scan_expr_stack(arena, *e, out); }
                }
                Stmt::UseBind { name, value } => {
                    if let Some(&vt) = self.stmt_var_ty.get(&sid) {
                        self.add_stack_slot(&mut out.cur, vt);
                        if let Some(&cf) = self.stmt_close.get(&sid) && out.seen_c.insert(cf) { out.callees.push(cf); }
                    }
                    out.def(name);
                    self.scan_expr_stack(arena, *value, out);
                }
                Stmt::Unpack { names, value, shadow } => {
                    let vt = self.expr_ty[value.0 as usize];
                    self.add_stack_slot(&mut out.cur, vt);
                    if vt != NO_TY && let Ty::Struct(sid) = *self.types.get(vt) {
                        for (i, nm) in names.iter().enumerate() {
                            if nm != "_" && (*shadow || !out.in_scope(nm)) {
                                out.def(nm);
                                if let Some(f) = self.types.structs[sid.0 as usize].fields.get(i) {
                                    self.add_stack_slot(&mut out.cur, f.ty);
                                }
                            }
                        }
                    }
                    self.scan_expr_stack(arena, *value, out);
                }
                Stmt::With(e) => {
                    if self.stmt_with_key.contains_key(&sid) {
                        let et = self.expr_ty[e.0 as usize];
                        if et != NO_TY && !matches!(self.types.get(et), Ty::Ptr { .. }) { self.add_stack_slot(&mut out.cur, et); }
                    }
                    self.scan_expr_stack(arena, *e, out);
                }
                Stmt::Assign { target, op, value } => {
                    if *op == AssignOp::Set && let Expr::Ident(n) = arena.get_expr(*target).0 {
                        if n == "_" {
                            let vt = self.expr_ty[value.0 as usize];
                            if vt != NO_TY && !self.types.is_scalar(vt) && !matches!(arena.get_expr(*value).0, Expr::StructLit { .. } | Expr::ArrayLit(_)) {
                                self.add_stack_slot(&mut out.cur, vt);
                            }
                        } else if matches!(self.expr_res.get(target), Some(ExprRes::Local(_))) && !out.in_scope(n) {
                            self.add_stack_slot(&mut out.cur, self.expr_ty[target.0 as usize]);
                            out.def(n);
                        }
                    }
                    if !matches!(arena.get_expr(*target).0, Expr::Ident(n) if n == "_") {
                        self.add_opt_coerce(&mut out.cur, self.expr_ty[value.0 as usize], self.expr_ty[target.0 as usize]);
                    }
                    self.scan_expr_stack(arena, *target, out); self.scan_expr_stack(arena, *value, out);
                }
                Stmt::IncDec { target, .. } => self.scan_expr_stack(arena, *target, out),
                Stmt::Expr(e) => self.scan_expr_stack(arena, *e, out),
                Stmt::Return(Some(e)) => { self.add_opt_coerce(&mut out.cur, self.expr_ty[e.0 as usize], out.ret_ty); self.scan_expr_stack(arena, *e, out); }
                Stmt::Guard { cond, action } => {
                    self.scan_expr_stack(arena, *cond, out);
                    if let GuardAction::Return(Some(e)) = action { self.add_opt_coerce(&mut out.cur, self.expr_ty[e.0 as usize], out.ret_ty); self.scan_expr_stack(arena, *e, out); }
                }
                Stmt::If { cond_bind, cond, then_body, elifs, else_body } => {
                    self.scan_if_stack(arena, cond_bind.as_deref(), sid, *cond, then_body, elifs, else_body, out);
                }
                Stmt::While { bind, cond, invs, body } => {
                    self.scan_expr_stack(arena, *cond, out);
                    out.scopes.push(FxSet::default());
                    if let Some(&vt) = self.stmt_var_ty.get(&sid) { self.add_stack_slot(&mut out.cur, vt); }
                    if let Some(n) = bind { out.def(n); }
                    for &iv in invs { self.scan_expr_stack(arena, iv, out); }
                    self.scan_stmts_stack(arena, body, out);
                    out.scopes.pop();
                }
                Stmt::ForRange { var, start, end, filter, invs, body, .. } => {
                    self.scan_expr_stack(arena, *start, out); self.scan_expr_stack(arena, *end, out);
                    out.scopes.push(FxSet::default());
                    if let Some(&vt) = self.stmt_var_ty.get(&sid) { self.add_stack_slot(&mut out.cur, vt); }
                    out.def(var);
                    for &e in filter.iter().chain(invs) { self.scan_expr_stack(arena, e, out); }
                    self.scan_stmts_stack(arena, body, out);
                    out.scopes.pop();
                }
                Stmt::ForIter { var, idx_var, iter, filter, invs, body } => {
                    self.scan_expr_stack(arena, *iter, out);
                    out.scopes.push(FxSet::default());
                    if let Some(&vt) = self.stmt_var_ty.get(&sid) { self.add_stack_slot(&mut out.cur, vt); }
                    out.def(var);
                    if let Some(iv) = idx_var { self.add_stack_slot(&mut out.cur, self.types.u64_); out.def(iv); }
                    if let Some(f) = filter { self.scan_expr_stack(arena, *f, out); }
                    for &iv in invs { self.scan_expr_stack(arena, iv, out); }
                    self.scan_stmts_stack(arena, body, out);
                    out.scopes.pop();
                }
                Stmt::Match { scrut, arms } => self.scan_match_stack(arena, *scrut, arms, out),
                Stmt::Defer(b) | Stmt::Trust { body: b, .. } => self.scan_block_stack(arena, b, out),
                _ => {}
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_if_stack(&self, arena: &Arena, bind: Option<&str>, sid: StmtId, cond: ExprId, tb: &[StmtId], elifs: &[(Option<String>, ExprId, Vec<StmtId>)], eb: &[StmtId], out: &mut FnInfo) {
        self.scan_expr_stack(arena, cond, out);
        out.scopes.push(FxSet::default());
        if let Some(n) = bind {
            let ct = self.expr_ty[cond.0 as usize];
            let vt = self.stmt_var_ty.get(&sid).copied().unwrap_or_else(|| if ct != NO_TY { self.types.unwrap_opt(ct).unwrap_or(ct) } else { NO_TY });
            self.add_stack_slot(&mut out.cur, vt); out.def(n);
        }
        self.scan_stmts_stack(arena, tb, out);
        out.scopes.pop();
        for (bn, ec, b) in elifs {
            self.scan_expr_stack(arena, *ec, out);
            out.scopes.push(FxSet::default());
            if let Some(n) = bn {
                let ct = self.expr_ty[ec.0 as usize];
                if ct != NO_TY { self.add_stack_slot(&mut out.cur, self.types.unwrap_opt(ct).unwrap_or(ct)); }
                out.def(n);
            }
            self.scan_stmts_stack(arena, b, out);
            out.scopes.pop();
        }
        self.scan_block_stack(arena, eb, out);
    }

    fn scan_pat_stack(&self, p: &Pattern, eid: EnumId, out: &mut FnInfo) {
        match p {
            Pattern::Variant { name, binds, .. } if !binds.is_empty() => {
                if let Some(vi) = self.types.enums[eid.0 as usize].variant_index(name) {
                    for (bn, (_, ft, _)) in binds.iter().zip(self.types.enums[eid.0 as usize].variants[vi].fields.iter()) {
                        self.add_stack_slot(&mut out.cur, *ft); out.def(bn);
                    }
                }
            }
            Pattern::Or(ps) => {
                let (base, mut mx) = (out.cur, out.cur);
                for x in ps { out.cur = base; self.scan_pat_stack(x, eid, out); mx = mx.max(out.cur); }
                out.cur = mx;
            }
            _ => {}
        }
    }

    fn scan_match_stack(&self, arena: &Arena, scrut: ExprId, arms: &[MatchArm], out: &mut FnInfo) {
        self.scan_expr_stack(arena, scrut, out);
        let st = self.expr_ty[scrut.0 as usize];
        for a in arms {
            out.scopes.push(FxSet::default());
            if st != NO_TY && let Some((eid, _)) = self.types.enum_id_of(st) { self.scan_pat_stack(&a.pat, eid, out); }
            self.scan_stmts_stack(arena, &a.body, out);
            out.scopes.pop();
        }
    }

    fn scan_expr_stack(&self, arena: &Arena, id: ExprId, out: &mut FnInfo) {
        let (e, span) = arena.get_expr(id);
        if matches!(self.expr_res.get(&id), Some(ExprRes::ConstStr(_))) { out.cur = align_up(out.cur, 8).saturating_add(16); return; }
        match e {
            Expr::AddrOf(inner) => {
                let mut cur = *inner;
                loop {
                    match arena.get_expr(cur).0 {
                        Expr::Ident(n) if matches!(self.expr_res.get(&cur), Some(ExprRes::Local(_))) => { out.addr_taken.insert(n.clone()); break; }
                        Expr::Field { base, .. } | Expr::Index { base, .. } => cur = *base,
                        _ => break,
                    }
                }
                self.scan_expr_stack(arena, *inner, out);
            }
            Expr::Call { callee, args, .. } => {
                let res = self.expr_res.get(&id);
                match res {
                    Some(ExprRes::Builtin(Builtin::DropVal(Some(f)))) if out.seen_c.insert(*f) => out.callees.push(*f),
                    Some(ExprRes::Fn(f) | ExprRes::MethodCall { func: f, .. }) => {
                        if out.seen_c.insert(*f) { out.callees.push(*f); }
                        self.scan_default_args_stack(arena, id, *f, args, out);
                    }
                    Some(ExprRes::PushFStr { buf_sid, buf_new, push_buf, close_fn, parts, need_alias_check, .. }) => {
                        for &f in parts { if out.seen_c.insert(f) { out.callees.push(f); } }
                        if *need_alias_check {
                            for f in [*buf_new, *push_buf, *close_fn] { if out.seen_c.insert(f) { out.callees.push(f); } }
                            let bl = self.types.structs[buf_sid.0 as usize].layout;
                            out.cur = align_up(out.cur, bl.align.max(1)).saturating_add(bl.size);
                            out.cur = align_up(out.cur, 8).saturating_add(8);
                        }
                    }
                    Some(ExprRes::IfaceCall { .. }) => { out.indirect.get_or_insert(span); }
                    Some(ExprRes::EnumConstruct(..)) => {
                        let et = self.expr_ty[id.0 as usize];
                        if et != NO_TY && !self.types.is_scalar(et) { self.add_stack_slot(&mut out.cur, et); }
                    }
                    Some(ExprRes::Builtin(_) | ExprRes::ExternFn(_) | ExprRes::TypeSize(_) | ExprRes::TypeAlign(_)) => {}
                    _ => if self.expr_ty[callee.0 as usize] != NO_TY && matches!(self.types.get(self.expr_ty[callee.0 as usize]), Ty::FnPtr { .. } | Ty::Closure { .. }) {
                        out.indirect.get_or_insert(span);
                    },
                }
                let rt = self.expr_ty[id.0 as usize];
                if !matches!(res, Some(ExprRes::EnumConstruct(..) | ExprRes::TypeSize(_) | ExprRes::TypeAlign(_)))
                    && rt != NO_TY && rt != self.types.void && !self.types.is_scalar(rt)
                {
                    self.add_stack_slot(&mut out.cur, rt);
                }
                if !matches!(arena.get_expr(*callee).0, Expr::Ident(_)) { self.scan_expr_stack(arena, *callee, out); }
                self.scan_call_arg_coercions(id, *callee, res, args, &mut out.cur);
                for a in args { self.scan_expr_stack(arena, a.value, out); }
            }
            Expr::IfExpr { cond_bind, cond, then_body, elifs, else_body } => {
                self.add_nonscalar_expr(id, &mut out.cur);
                self.scan_if_stack(arena, cond_bind.as_deref(), StmtId(u32::MAX), *cond, then_body, elifs, else_body, out);
            }
            Expr::MatchExpr { scrut, arms } => { self.add_nonscalar_expr(id, &mut out.cur); self.scan_match_stack(arena, *scrut, arms, out); }
            Expr::Catch { inner, arms, .. } => { self.add_nonscalar_expr(id, &mut out.cur); self.scan_expr_stack(arena, *inner, out); for a in arms { self.scan_block_stack(arena, &a.body, out); } }
            Expr::Trust { body, .. } => { self.add_nonscalar_expr(id, &mut out.cur); self.scan_block_stack(arena, body, out); }
            Expr::Unary { inner: x, .. } | Expr::Deref(x) | Expr::Cast { inner: x, .. } | Expr::Try(x) | Expr::Field { base: x, .. } => self.scan_expr_stack(arena, *x, out),
            Expr::None => self.add_nonscalar_expr(id, &mut out.cur),
            Expr::Coalesce { lhs, rhs } => {
                self.add_nonscalar_expr(id, &mut out.cur);
                self.add_opt_coerce(&mut out.cur, self.expr_ty[rhs.0 as usize], self.expr_ty[id.0 as usize]);
                self.scan_expr_stack(arena, *lhs, out); self.scan_expr_stack(arena, *rhs, out);
            }
            Expr::Binary { lhs, rhs, .. } | Expr::Index { base: lhs, idx: rhs, .. } => { self.scan_expr_stack(arena, *lhs, out); self.scan_expr_stack(arena, *rhs, out); }
            Expr::Str(_) => { out.cur = align_up(out.cur, 8).saturating_add(16); }
            Expr::FStr(ps) => {
                let stack_buf = matches!(self.expr_res.get(&id), Some(ExprRes::FStr { mode: FStrMode::ViewStack, .. }));
                if stack_buf { out.cur = align_up(out.cur, 16).saturating_add(288); }
                else { let et = self.expr_ty[id.0 as usize]; if et != NO_TY { self.add_stack_slot(&mut out.cur, et); } }
                if let Some(ExprRes::FStr { buf_new, parts, close_fn, .. }) = self.expr_res.get(&id) {
                    if !stack_buf { out.callees.push(*buf_new); }
                    out.callees.extend(close_fn);
                    for &f in parts { out.callees.push(f); }
                }
                for p in ps { if let FPart::Expr(x, _) = p { self.scan_expr_stack(arena, *x, out); } }
            }
            Expr::Slice { base, start, end } => {
                out.cur = align_up(out.cur, 8).saturating_add(16);
                self.scan_expr_stack(arena, *base, out);
                for x in [*start, *end].into_iter().flatten() { self.scan_expr_stack(arena, x, out); }
            }
            Expr::ArrayLit(es) => {
                let et = self.expr_ty[id.0 as usize];
                if et != NO_TY && !self.types.is_scalar(et) { self.add_stack_slot(&mut out.cur, et); }
                let inn = if et != NO_TY && let Ty::Array { inner, .. } | Ty::Slice { inner, .. } = *self.types.get(et) { inner } else { NO_TY };
                for &x in es { self.add_opt_coerce(&mut out.cur, self.expr_ty[x.0 as usize], inn); self.scan_expr_stack(arena, x, out); }
            }
            Expr::ChainedCmp { vals: es, .. } => for &x in es { self.scan_expr_stack(arena, x, out); },
            Expr::StructLit { fields, .. } => {
                let et = self.expr_ty[id.0 as usize];
                if et != NO_TY && !self.types.is_scalar(et) { self.add_stack_slot(&mut out.cur, et); }
                let sid_o = (et != NO_TY).then(|| if let Ty::Struct(s) = *self.types.get(et) { Some(s) } else { None }).flatten();
                for (fi, f) in fields.iter().enumerate() {
                    if let Some(s) = sid_o {
                        let si = &self.types.structs[s.0 as usize];
                        let k = f.name.as_ref().and_then(|n| si.field_index(n)).unwrap_or(fi);
                        if let Some(fd) = si.fields.get(k) { self.add_opt_coerce(&mut out.cur, self.expr_ty[f.value.0 as usize], fd.ty); }
                    }
                    self.scan_expr_stack(arena, f.value, out);
                }
            }
            Expr::Lambda { .. } => if let Some(ExprRes::Closure { captures, .. }) = self.expr_res.get(&id) {
                out.cur = align_up(out.cur, 8).saturating_add(16 + (captures.len() as u64) * 8);
            },
            Expr::InList { val, items } => { self.scan_expr_stack(arena, *val, out); for &x in items { self.scan_expr_stack(arena, x, out); } }
            _ => {}
        }
    }

    #[inline]
    fn add_opt_coerce(&self, cur: &mut u64, from: TyId, to: TyId) {
        if to != NO_TY && from != NO_TY && from != to && matches!(self.types.get(to), Ty::Opt(_)) { self.add_stack_slot(cur, to); }
    }

    fn scan_call_arg_coercions(&self, id: ExprId, callee: ExprId, res: Option<&ExprRes>, args: &[CallArg], cur: &mut u64) {
        let ord = self.call_arg_order.get(&id);
        for (ai, a) in args.iter().enumerate() {
            let pi = ord.and_then(|o| o.get(ai).copied()).unwrap_or(ai);
            let pt = match res {
                Some(ExprRes::Fn(f) | ExprRes::MethodCall { func: f, .. }) => self.fns[f.0 as usize].params.get(pi).map(|p| p.1),
                Some(ExprRes::IfaceCall { iface, method, .. }) => self.types.ifaces[iface.0 as usize].methods[*method].params.get(pi).map(|p| p.1),
                Some(ExprRes::ExternFn(e)) => self.externs[e.0 as usize].params.get(pi).map(|p| p.1),
                Some(ExprRes::EnumConstruct(eid, vi)) => self.types.enums[eid.0 as usize].variants[*vi as usize].fields.get(pi).map(|p| p.1),
                Some(ExprRes::Builtin(_) | ExprRes::PushFStr { .. }) => None,
                _ => {
                    let ct = self.expr_ty[callee.0 as usize];
                    if ct != NO_TY && let Ty::FnPtr { params, .. } | Ty::Closure { params, .. } = self.types.get(ct) { params.get(pi).copied() } else { None }
                }
            };
            if let Some(p) = pt { self.add_opt_coerce(cur, self.expr_ty[a.value.0 as usize], p); }
        }
    }

    #[inline]
    fn add_nonscalar_expr(&self, id: ExprId, cur: &mut u64) {
        let et = self.expr_ty[id.0 as usize];
        if et != NO_TY && et != self.types.void && !self.types.is_scalar(et) { self.add_stack_slot(cur, et); }
    }

    fn scan_default_args_stack(&self, arena: &Arena, id: ExprId, f: FnId, args: &[CallArg], out: &mut FnInfo) {
        let sig = &self.fns[f.0 as usize];
        if sig.defaults.is_empty() || args.len() >= sig.params.len() { return; }
        let ord = self.call_arg_order.get(&id);
        for (pi, (_, pt, _)) in sig.params.iter().enumerate() {
            let provided = match ord { Some(o) => o.contains(&pi), None => pi < args.len() };
            if !provided && let Some(def) = sig.default_of(pi) {
                self.add_opt_coerce(&mut out.cur, self.expr_ty[def.0 as usize], *pt);
                self.scan_expr_stack(arena, def, out);
            }
        }
    }
}
