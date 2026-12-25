//! Whole-program reachability and unreachable user-function reporting (`check --dead`).
use super::*;
use crate::span::SourceMap;

enum Roots<'a> { Report, Production, Tests(&'a str) }

impl Checked {
    pub fn format_dead(&self, _sm: &SourceMap) -> String {
        let live = self.reachable_fns(Roots::Report, &mut []);
        let dead: Vec<_> = (0..self.fns.len())
            .filter(|&fid| !live[fid] && self.is_dead_user_fn(fid))
            .collect();
        if dead.is_empty() { return String::new(); }
        let mut out = format!("dead({}):", dead.len());
        for fid in dead {
            let f = &self.fns[fid];
            out.push(' ');
            out.push_str(&self.program.modules[f.module].name);
            out.push('.');
            if let Some(rn) = self.recv_name(f) {
                out.push_str(rn);
                out.push('.');
            }
            out.push_str(&f.name);
        }
        out.push('\n');
        out
    }

    fn is_std_mod(&self, mi: usize) -> bool {
        self.program.modules.get(mi).is_some_and(|m| m.is_std)
    }

    fn recv_name(&self, f: &FnSig) -> Option<&str> {
        f.recv.map(|s| self.types.structs[s.0 as usize].name.as_str())
            .or_else(|| f.recv_enum.map(|e| self.types.enums[e.0 as usize].name.as_str()))
    }

    fn recv_is_mono(&self, f: &FnSig) -> bool {
        f.recv.is_some_and(|s| self.types.structs[s.0 as usize].generic_origin.is_some())
            || f.recv_enum.is_some_and(|e| self.types.enums[e.0 as usize].generic_origin.is_some())
    }

    fn is_dead_user_fn(&self, fid: usize) -> bool {
        let f = &self.fns[fid];
        if f.is_test || f.is_mono || f.module >= self.program.modules.len() || self.is_std_mod(f.module) {
            return false;
        }
        !self.recv_is_mono(f)
    }

    // Record the first reachable reference to each requested function, including function values.
    pub(crate) fn production_refs(&self, refs: &mut [(FnId, Option<Span>)]) {
        self.reachable_fns(Roots::Production, refs);
    }

    pub(crate) fn test_fns(&self, filter: &str) -> Vec<bool> {
        self.reachable_fns(Roots::Tests(filter), &mut [])
    }

    fn reachable_fns(&self, roots: Roots<'_>, refs: &mut [(FnId, Option<Span>)]) -> Vec<bool> {
        let nf = self.fns.len();
        let mut fn_drops: Vec<Vec<FnId>> = vec![Vec::new(); nf];
        for owner in &self.drops.implicit.owners {
            if let Some(m) = owner.method && (owner.caller.0 as usize) < nf {
                fn_drops[owner.caller.0 as usize].push(m);
            }
        }
        let mut w = Walk {
            c: self, refs,
            fn_live: vec![false; nf],
            glob_live: vec![false; self.globals.len()],
            wl: Vec::new(),
        };
        let mut main_fn = None;
        for f in &self.fns {
            if !f.is_test && f.recv.is_none() && f.recv_enum.is_none() && f.name == "main"
                && (main_fn.is_none() || f.module == 0)
            {
                main_fn = Some(f.id);
            }
        }
        if let Roots::Tests(filter) = roots {
            // The test driver executes only cases from its explicitly selected root.
            for f in &self.fns {
                if f.is_test && f.module == 0 && f.name.contains(filter) { w.mark_fn(f.id); }
            }
        } else if let Some(entry) = main_fn {
            w.mark_fn(entry);
        }
        // Public declarations can be exported even when a file also has main().
        if matches!(roots, Roots::Production) || (matches!(roots, Roots::Report) && main_fn.is_none()) {
            for f in &self.fns {
                if !f.is_test && !f.is_private && !self.is_std_mod(f.module)
                    && (!f.is_mono || matches!(roots, Roots::Production))
                    && self.recv_name(f).is_none_or(|rn| !rn.starts_with('_'))
                {
                    w.mark_fn(f.id);
                }
            }
        }
        if matches!(roots, Roots::Report) {
            for f in &self.fns {
                if f.is_test && !self.is_std_mod(f.module) { w.mark_fn(f.id); }
            }
        }
        for (gi, g) in self.globals.iter().enumerate() {
            if let Some(init) = g.init && has_call(&self.program.arena, init) {
                w.mark_glob(gi);
            }
        }
        let mut qi = 0;
        while qi < w.wl.len() {
            let fid = w.wl[qi];
            qi += 1;
            w.walk_fn(fid, &fn_drops[fid]);
        }
        w.fn_live
    }
}

struct Walk<'a, 'b> {
    refs: &'b mut [(FnId, Option<Span>)],
    c: &'a Checked,
    fn_live: Vec<bool>,
    glob_live: Vec<bool>,
    wl: Vec<usize>,
}

impl Walk<'_, '_> {
    fn mark_fn(&mut self, id: FnId) {
        let i = id.0 as usize;
        if i < self.fn_live.len() && !self.fn_live[i] {
            self.fn_live[i] = true;
            self.wl.push(i);
        }
    }

    fn mark_glob(&mut self, gi: usize) {
        if gi < self.glob_live.len() && !self.glob_live[gi] {
            self.glob_live[gi] = true;
            if let Some(init) = self.c.globals[gi].init {
                self.walk_expr(init);
            }
        }
    }

    fn walk_fn(&mut self, fid: usize, drops: &[FnId]) {
        if let Some(&ty) = self.c.drops.helpers.get(&FnId(fid as u32)) {
            self.mark_drop_children(ty);
        }
        if let Some((_, _, reqs, ens, body)) = self.c.fn_bodies.get(fid) {
            for &e in reqs { self.walk_expr(e); }
            for &e in ens { self.walk_expr(e); }
            self.walk_stmts(body);
        }
        for &cf in drops { self.mark_fn(cf); }
    }

    fn mark_drop_children(&mut self, ty: TyId) {
        let c = self.c;
        let mut mark = |t: TyId| {
            if let Some(f) = c.drops.call(t) { self.mark_fn(f); }
        };
        match *c.types.get(ty) {
            Ty::Struct(id) => for f in &c.types.structs[id.0 as usize].fields { mark(f.ty); },
            Ty::Enum(id) => for v in &c.types.enums[id.0 as usize].variants {
                for &(_, ft, _) in &v.fields { mark(ft); }
            },
            Ty::Opt(inner) | Ty::Array { inner, len: 1.. } => mark(inner),
            _ => {}
        }
    }

    fn walk_stmts(&mut self, stmts: &[StmtId]) {
        let arena = &self.c.program.arena;
        for &sid in stmts {
            if let Some(&e) = arena.fail_payloads.get(&sid) { self.walk_expr(e); }
            if let Some(&cf) = self.c.stmt_close.get(&sid) { self.mark_fn(cf); }
            match arena.get_stmt(sid).0 {
                Stmt::Assign { target, value, .. } => { self.walk_expr(*target); self.walk_expr(*value); }
                Stmt::IncDec { target, .. } | Stmt::Expr(target) | Stmt::With(target)
                | Stmt::UseBind { value: target, .. } | Stmt::Unpack { value: target, .. } => self.walk_expr(*target),
                Stmt::DeclVar { value: Some(e), .. } | Stmt::Return(Some(e)) => self.walk_expr(*e),
                Stmt::Guard { cond, action } => {
                    self.walk_expr(*cond);
                    if let GuardAction::Return(Some(e)) = action { self.walk_expr(*e); }
                }
                Stmt::If { cond, then_body, elifs, else_body, .. } => self.walk_if(*cond, then_body, elifs, else_body),
                Stmt::While { cond, invs, body, .. } => {
                    self.walk_expr(*cond);
                    for &e in invs { self.walk_expr(e); }
                    self.walk_stmts(body);
                }
                Stmt::ForRange { start, end, filter, invs, body, .. } => {
                    self.walk_expr(*start);
                    self.walk_expr(*end);
                    if let Some(f) = filter { self.walk_expr(*f); }
                    for &e in invs { self.walk_expr(e); }
                    self.walk_stmts(body);
                }
                Stmt::ForIter { iter, filter, invs, body, .. } => {
                    self.walk_expr(*iter);
                    if let Some(f) = filter { self.walk_expr(*f); }
                    for &e in invs { self.walk_expr(e); }
                    self.walk_stmts(body);
                }
                Stmt::Match { scrut, arms } => self.walk_match(*scrut, arms),
                Stmt::Defer(body) | Stmt::Trust { body, .. } => self.walk_stmts(body),
                Stmt::DeclVar { value: None, .. } | Stmt::Return(None) | Stmt::Fail(_) | Stmt::Break | Stmt::Continue => {}
            }
        }
    }

    fn walk_if(&mut self, cond: ExprId, then_b: &[StmtId], elifs: &[(Option<String>, ExprId, Vec<StmtId>)], else_b: &[StmtId]) {
        self.walk_expr(cond);
        self.walk_stmts(then_b);
        for (_, c, b) in elifs { self.walk_expr(*c); self.walk_stmts(b); }
        self.walk_stmts(else_b);
    }

    fn walk_match(&mut self, scrut: ExprId, arms: &[MatchArm]) {
        self.walk_expr(scrut);
        for a in arms { self.walk_stmts(&a.body); }
    }

    fn walk_expr(&mut self, id: ExprId) {
        if let Some(&(method, _)) = self.c.drops.implicit.temps.get(&id) {
            self.mark_fn(method);
        }
        if let Some(&vt) = self.c.expr_iface_box.get(&id)
            && let Some((_, _, fids)) = self.c.vtables.get(vt as usize)
        {
            for &f in fids { self.mark_fn(f); }
        }
        if let Some(res) = self.c.expr_res.get(&id) {
            match res {
                ExprRes::Fn(f) | ExprRes::FnVal(f) => {
                    for (target, first) in &mut *self.refs {
                        if f == target && first.is_none() {
                            let arena = &self.c.program.arena;
                            let (expr, span) = arena.get_expr(id);
                            *first = Some(if let Expr::Call { callee, .. } = expr { arena.get_expr(*callee).1 } else { span });
                        }
                    }
                    self.mark_fn(*f);
                }
                ExprRes::MethodCall { func: f, .. } | ExprRes::Closure { thunk: f, .. } | ExprRes::Builtin(Builtin::DropVal(Some(f))) => self.mark_fn(*f),
                ExprRes::Global(gid) => self.mark_glob(gid.0 as usize),
                ExprRes::FStr { buf_new, parts, close_fn, mode } => {
                    if *mode != FStrMode::ViewStack { self.mark_fn(*buf_new); }
                    if let Some(cf) = close_fn { self.mark_fn(*cf); }
                    for &f in parts { self.mark_fn(f); }
                }
                ExprRes::PushFStr { push_fn, buf_new, push_buf, close_fn, parts, need_alias_check, .. } => {
                    self.mark_fn(*push_fn);
                    for &f in parts { self.mark_fn(f); }
                    if *need_alias_check {
                        self.mark_fn(*buf_new);
                        self.mark_fn(*push_buf);
                        self.mark_fn(*close_fn);
                    }
                }
                _ => {}
            }
        }
        match self.c.program.arena.get_expr(id).0 {
            Expr::Unary { inner, .. } | Expr::Cast { inner, .. } | Expr::AddrOf(inner)
            | Expr::Deref(inner) | Expr::Field { base: inner, .. } | Expr::Try(inner)
            | Expr::GenericRef { base: inner, .. } => self.walk_expr(*inner),
            Expr::Binary { lhs, rhs, .. } | Expr::Index { base: lhs, idx: rhs, .. }
            | Expr::Coalesce { lhs, rhs } => { self.walk_expr(*lhs); self.walk_expr(*rhs); }
            Expr::Slice { base, start, end } => {
                self.walk_expr(*base);
                if let Some(s) = start { self.walk_expr(*s); }
                if let Some(e) = end { self.walk_expr(*e); }
            }
            Expr::Call { callee, args, .. } => {
                self.walk_expr(*callee);
                for a in args { self.walk_expr(a.value); }
            }
            Expr::ChainedCmp { vals, .. } | Expr::ArrayLit(vals) => for &e in vals { self.walk_expr(e); },
            Expr::FStr(parts) => for p in parts { if let FPart::Expr(e, _) = p { self.walk_expr(*e); } },
            Expr::InList { val, items } => { self.walk_expr(*val); for &e in items { self.walk_expr(e); } }
            Expr::StructLit { fields, .. } => {
                // An exported factory can hand a concrete callback to an external caller.
                if !self.refs.is_empty() && let Ty::Struct(s) = self.c.types.get(self.c.ty_of(id))
                    && let Some(invoke) = self.c.types.owned_invoke(*s)
                {
                    self.mark_fn(invoke);
                }
                for f in fields { self.walk_expr(f.value); }
            }
            Expr::IfExpr { cond, then_body, elifs, else_body, .. } => self.walk_if(*cond, then_body, elifs, else_body),
            Expr::MatchExpr { scrut, arms } => self.walk_match(*scrut, arms),
            Expr::Trust { body, .. } => self.walk_stmts(body),
            Expr::Catch { inner, arms, .. } => {
                self.walk_expr(*inner);
                for a in arms { self.walk_stmts(&a.body); }
            }
            Expr::Int(_) | Expr::Float(_) | Expr::Bool(_) | Expr::Char(_) | Expr::Str(_)
            | Expr::None | Expr::Ident(_) | Expr::DotIdent(_) | Expr::Lambda { .. } => {}
        }
    }
}

fn has_call(arena: &Arena, id: ExprId) -> bool {
    match arena.get_expr(id).0 {
        Expr::Call { .. } | Expr::FStr(_) | Expr::IfExpr { .. } | Expr::MatchExpr { .. }
        | Expr::Catch { .. } | Expr::Try(_) | Expr::Trust { .. } => true,
        Expr::Unary { inner, .. } | Expr::Cast { inner, .. } | Expr::AddrOf(inner)
        | Expr::Deref(inner) | Expr::Field { base: inner, .. } | Expr::GenericRef { base: inner, .. } => has_call(arena, *inner),
        Expr::Binary { lhs, rhs, .. } | Expr::Index { base: lhs, idx: rhs, .. }
        | Expr::Coalesce { lhs, rhs } => has_call(arena, *lhs) || has_call(arena, *rhs),
        Expr::Slice { base, start, end } => has_call(arena, *base)
            || start.is_some_and(|e| has_call(arena, e))
            || end.is_some_and(|e| has_call(arena, e)),
        Expr::ChainedCmp { vals, .. } | Expr::ArrayLit(vals) => vals.iter().any(|&e| has_call(arena, e)),
        Expr::InList { val, items } => has_call(arena, *val) || items.iter().any(|&e| has_call(arena, e)),
        Expr::StructLit { fields, .. } => fields.iter().any(|f| has_call(arena, f.value)),
        Expr::Int(_) | Expr::Float(_) | Expr::Bool(_) | Expr::Char(_) | Expr::Str(_)
        | Expr::None | Expr::Ident(_) | Expr::DotIdent(_) | Expr::Lambda { .. } => false,
    }
}
