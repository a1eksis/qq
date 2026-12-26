//! Lexical scope shared by capture analysis and implicit module discovery.
use super::{Arena, AssignOp, Decl, Expr, ExprId, FnDecl, FPart, GuardAction, MatchArm, Module, Pattern, Stmt, StmtId, TypeExpr};

impl Module {
    // A method can omit the parameters already declared by its receiver.
    pub(crate) fn receiver_params<'a>(&'a self, fd: &'a FnDecl) -> &'a [String] {
        if !fd.recv_type_params.is_empty() { return &fd.recv_type_params; }
        let Some(recv) = &fd.recv else { return &[] };
        self.decls.iter().find_map(|d| match d {
            Decl::Struct { name, type_params, .. } | Decl::Enum { name, type_params, .. }
                if name == recv => Some(type_params.as_slice()),
            _ => None,
        }).unwrap_or_default()
    }
}

pub(crate) trait Visit<'a> {
    fn arena(&self) -> &'a Arena;
    fn locals(&mut self) -> &mut Vec<&'a str>;
    fn expr(&mut self, id: ExprId);
    fn assign(&mut self, name: &'a str);
    fn assign_typed(&mut self, name: &'a str, _ty: Option<&'a TypeExpr>) { self.assign(name); }
    fn open_fields(&mut self, _value: ExprId) {}

    // Tuple destinations shadow captures except for the immutable receiver.
    fn unpack(&mut self, name: &'a str) {
        if name == "self" { self.assign(name); } else { self.bind(name); }
    }

    fn ty(&mut self, _ty: &'a TypeExpr) {}
    fn qualified_pattern(&mut self, _prefix: &'a str) {}

    fn bind(&mut self, name: &'a str) { self.bind_typed(name, None); }

    fn bind_typed(&mut self, name: &'a str, _ty: Option<&'a TypeExpr>) {
        if name != "_" { self.locals().push(name); }
    }

    fn maybe_ty(&mut self, t: &'a Option<TypeExpr>) {
        if let Some(t) = t { self.ty(t); }
    }

    fn list(&mut self, ids: &[ExprId]) {
        for &e in ids { self.expr(e); }
    }

    fn branch(&mut self, body: &[StmtId], bind: Option<&'a str>) {
        let mark = self.locals().len();
        if let Some(n) = bind { self.bind(n); }
        self.block(body);
        self.locals().truncate(mark);
    }

    fn branches(&mut self, bind: Option<&'a str>, cond: ExprId, body: &[StmtId], elifs: &'a [(Option<String>, ExprId, Vec<StmtId>)], tail: &[StmtId]) {
        self.expr(cond);
        self.branch(body, bind);
        for (b, e, stmts) in elifs { self.expr(*e); self.branch(stmts, b.as_deref()); }
        self.branch(tail, None);
    }

    fn arms(&mut self, scrut: ExprId, arms: &'a [MatchArm]) {
        self.expr(scrut);
        for ar in arms {
            let mark = self.locals().len();
            let pats = match &ar.pat { Pattern::Or(ps) => ps.as_slice(), p => std::slice::from_ref(p) };
            for pat in pats {
                if let Pattern::Variant { name, dot: false, binds } = pat
                    && binds.is_empty() && let Some((prefix, _)) = name.split_once('.') {
                    self.qualified_pattern(prefix);
                }
            }
            if let Some(Pattern::Variant { binds, .. }) = pats.first() {
                for n in binds { self.bind(n); }
            }
            self.block(&ar.body);
            self.locals().truncate(mark);
        }
    }

    fn literal_type(&self, id: ExprId) -> Option<&'a TypeExpr> {
        if let Expr::StructLit { ty, .. } = self.arena().get_expr(id).0 { ty.as_ref() } else { None }
    }

    fn block(&mut self, body: &[StmtId]) { self.walk_block(body); }

    fn walk_block(&mut self, body: &[StmtId]) {
        for &sid in body {
            let mark = self.locals().len();
            if let Some(&e) = self.arena().fail_payloads.get(&sid) { self.expr(e); }
            match self.arena().get_stmt(sid).0 {
                Stmt::Assign { target, op, value } => {
                    self.expr(*value);
                    if *op == AssignOp::Set && let Expr::Ident(n) = self.arena().get_expr(*target).0 { self.assign_typed(n, self.literal_type(*value)); }
                    else { self.expr(*target); }
                }
                Stmt::DeclVar { name, value, ty } => {
                    if let Some(t) = ty { self.ty(t); }
                    if let Some(v) = value { self.expr(*v); }
                    self.bind_typed(name, ty.as_ref());
                }
                Stmt::UseBind { name, value } => { self.expr(*value); self.bind_typed(name, self.literal_type(*value)); }
                Stmt::Unpack { names, value, shadow } => {
                    self.expr(*value);
                    for n in names {
                        if *shadow { self.bind(n); } else { self.unpack(n); }
                    }
                }
                Stmt::With(e) => { self.expr(*e); self.open_fields(*e); }
                Stmt::IncDec { target: e, .. } | Stmt::Expr(e) | Stmt::Return(Some(e)) => self.expr(*e),
                Stmt::Guard { cond, action } => {
                    self.expr(*cond);
                    if let GuardAction::Return(Some(e)) = action { self.expr(*e); }
                }
                Stmt::If { cond_bind, cond, then_body, elifs, else_body } => self.branches(cond_bind.as_deref(), *cond, then_body, elifs, else_body),
                Stmt::Match { scrut, arms } => self.arms(*scrut, arms),
                Stmt::While { bind, cond, invs, body } => {
                    self.expr(*cond);
                    if let Some(n) = bind { self.bind(n); }
                    self.list(invs);
                    self.block(body);
                    self.locals().truncate(mark);
                }
                Stmt::ForRange { var, start, end, filter, invs, body, .. } => {
                    self.expr(*start);
                    self.expr(*end);
                    self.bind(var);
                    if let Some(e) = filter { self.expr(*e); }
                    self.list(invs);
                    self.block(body);
                    self.locals().truncate(mark);
                }
                Stmt::ForIter { idx_var, var, iter, filter, invs, body } => {
                    self.expr(*iter);
                    if let Some(n) = idx_var { self.bind(n); }
                    self.bind(var);
                    if let Some(e) = filter { self.expr(*e); }
                    self.list(invs);
                    self.block(body);
                    self.locals().truncate(mark);
                }
                Stmt::Defer(b) | Stmt::Trust { body: b, .. } => self.branch(b, None),
                Stmt::Return(None) | Stmt::Break | Stmt::Continue | Stmt::Fail(_) => {}
            }
        }
    }

    fn children(&mut self, expr: &'a Expr) {
        match expr {
            Expr::Field { base, .. } => self.expr(*base),
            Expr::Cast { inner, ty } => { self.ty(ty); self.expr(*inner); }
            Expr::Unary { inner, .. } | Expr::AddrOf(inner) | Expr::Deref(inner) | Expr::Try(inner) => self.expr(*inner),
            Expr::GenericRef { base, type_args } => { for t in type_args { self.ty(t); } self.expr(*base); }
            Expr::Binary { lhs, rhs, .. } | Expr::Coalesce { lhs, rhs } | Expr::Index { base: lhs, idx: rhs, .. } => {
                self.expr(*lhs); self.expr(*rhs);
            }
            Expr::FStr(parts) => {
                for part in parts { if let FPart::Expr(e, _) = part { self.expr(*e); } }
            }
            Expr::ArrayLit(ids) | Expr::ChainedCmp { vals: ids, .. } => self.list(ids),
            Expr::InList { val, items } => { self.expr(*val); self.list(items); }
            Expr::Call { callee, args, type_args } => {
                self.expr(*callee);
                for t in type_args { self.ty(t); }
                for a in args { self.expr(a.value); }
            }
            Expr::Slice { base, start, end } => {
                self.expr(*base);
                if let Some(s) = start { self.expr(*s); }
                if let Some(e) = end { self.expr(*e); }
            }
            Expr::StructLit { fields, ty } => { self.maybe_ty(ty); for f in fields { self.expr(f.value); } }
            Expr::IfExpr { cond_bind, cond, then_body, elifs, else_body } => self.branches(cond_bind.as_deref(), *cond, then_body, elifs, else_body),
            Expr::MatchExpr { scrut, arms } => self.arms(*scrut, arms),
            Expr::Catch { inner, arms, .. } => { self.expr(*inner); for a in arms { self.branch(&a.body, a.bind.as_deref()); } }
            Expr::Trust { body, .. } => self.branch(body, None),
            Expr::Lambda { params, body, .. } => {
                let mark = self.locals().len();
                for p in params { self.maybe_ty(&p.ty); self.bind_typed(&p.name, p.ty.as_ref()); }
                self.block(body);
                self.locals().truncate(mark);
            }
            Expr::Int(_) | Expr::Float(_) | Expr::Bool(_) | Expr::Char(_) | Expr::Str(_) | Expr::None | Expr::Ident(_) | Expr::DotIdent(_) => {}
        }
    }
}
