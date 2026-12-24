//! A may-close summary invalidates views. Only a whole owner closed on every
//! returning path, including propagated errors, can disarm caller cleanup.
use super::collect::Checker;
use super::fx::NO_TY;
use super::safety_sum::SafetySummaries;
use super::safety_util::{indirect_target, match_is_exhaustive, peel_casts, target_first};
use super::*;

impl Checker<'_> {
    pub(super) fn try_can_exit(&self, id: ExprId, inner: ExprId) -> bool {
        self.expr_has_err[inner.0 as usize] || matches!(self.expr_res.get(&id), Some(ExprRes::OptTry))
    }

    pub(super) fn catch_has_unhandled(&self, inner: ExprId, arms: &[CatchArm]) -> bool {
        self.expr_err.get(&inner).is_some_and(|tags| {
            !arms.iter().any(|a| a.tags.is_empty())
                && (tags.is_empty() || tags.iter().any(|tag| !arms.iter().any(|a| a.tags.contains(tag))))
        })
    }

    pub(super) fn compute_must_close_args(&self, arena: &Arena, sum: &mut SafetySummaries) {
        let may = &sum.fn_closes_arg;
        let mut work = Vec::new();
        let mut queued = vec![false; may.len()];
        for (i, f) in self.fns.iter().enumerate() {
            if may[i] == 0 { continue; }
            if self.drops.helpers.contains_key(&f.id)
                || (f.name == "close" && f.params.is_empty() && (f.recv.is_some() || f.recv_enum.is_some()))
            {
                sum.fn_must_close_arg[i] = u64::from(self.invalid_close(f.id).is_none());
            } else {
                queued[i] = true;
                work.push(i);
            }
        }
        // Start with direct hooks. A recursive cycle cannot prove itself.
        while let Some(i) = work.pop() {
            queued[i] = false;
            let f = &self.fns[i];
            let mut p = Proof { c: self, arena, sum, names: Vec::new(), closed: 0, exits: !0, lost: 0 };
            if f.recv.is_some() || f.recv_enum.is_some() { p.names.push(("self", 1)); }
            for (k, (name, ty, _)) in f.params.iter().enumerate().take(63) {
                // The may-close summary coalesces overflow parameters at bit 63.
                if k == 62 && f.params.len() > 63 { break; }
                if *ty != NO_TY && matches!(self.types.get(*ty), Ty::Ptr { is_const: false, .. }) {
                    p.names.push((name, 1 << (k+1)));
                }
            }
            if p.names.is_empty() { continue; }
            p.block(&self.fn_bodies[i].4);
            let bits = p.closed & p.exits & !p.lost & may[i];
            if bits & !sum.fn_must_close_arg[i] == 0 { continue; }
            sum.fn_must_close_arg[i] |= bits;
            for &caller in &self.callers[i] {
                let j = caller as usize;
                if !queued[j] && sum.fn_must_close_arg[j] != may[j] { work.push(j); queued[j] = true; }
            }
        }
    }
}

struct Proof<'a, 's> {
    c: &'a Checker<'s>,
    arena: &'a Arena,
    sum: &'a SafetySummaries,
    names: Vec<(&'a str, u64)>,
    closed: u64,   // Definitely closed on paths still executing this block.
    exits: u64,  // Intersection at normal and error returns.
    lost: u64,   // A rebinding or overwrite makes a former alias unreliable.
}

impl<'a> Proof<'a, '_> {
    fn root(&self, id: ExprId) -> u64 {
        match self.arena.get_expr(id).0 {
            Expr::Ident(n) if self.c.is_local_expr(id) => self.names.iter().rev().find(|(s,_)| *s == n).map_or(0, |v| v.1),
            Expr::AddrOf(x) => if let Expr::Deref(p) = self.arena.get_expr(*x).0 { self.root(*p) } else { 0 },
            _ => 0,
        }
    }

    fn bind(&mut self, name: &'a str, bit: u64) {
        if let Some((_, old)) = self.names.iter().rev().find(|(n,_)| *n == name) {
            self.lost |= old;
        } else if bit != 0 { self.names.push((name, bit)); }
    }

    fn branch(&mut self, body: &'a [StmtId], start: u64) -> u64 {
        self.closed = start;
        self.block(body);
        self.closed
    }

    fn choices(&mut self, bind: Option<&'a str>, cond: ExprId, body: &'a [StmtId],
        elifs: &'a [(Option<String>, ExprId, Vec<StmtId>)], tail: &'a [StmtId]) {
        self.expr(cond);
        if let Some(n) = bind { self.bind(n, 0); }
        let mut rest = self.closed;
        let mut common = self.branch(body, rest);
        for (name, e, stmts) in elifs {
            self.closed = rest;
            self.expr(*e);
            if let Some(n) = name { self.bind(n, 0); }
            rest = self.closed;
            common &= self.branch(stmts, rest);
        }
        self.closed = common & self.branch(tail, rest);
    }

    fn arms(&mut self, scrut: ExprId, arms: &'a [MatchArm]) {
        self.expr(scrut);
        let base = self.closed;
        let ty = self.c.expr_ty[scrut.0 as usize];
        let mut common = if ty != NO_TY && match_is_exhaustive(&self.c.types, ty, arms) { !0 } else { base };
        for a in arms {
            let p = match &a.pat { Pattern::Or(ps) => ps.first(), p => Some(p) };
            if let Some(Pattern::Variant { binds, .. }) = p { for n in binds { self.bind(n, 0); } }
            common &= self.branch(&a.body, base);
        }
        self.closed = common;
    }

    fn block(&mut self, body: &'a [StmtId]) {
        let mark = self.names.len();
        for &sid in body {
            match self.arena.get_stmt(sid).0 {
                Stmt::Return(v) => { if let Some(e) = v { self.expr(*e); } self.exits &= self.closed; self.closed = !0; break; }
                Stmt::Fail(_) => { if let Some(&e) = self.arena.fail_payloads.get(&sid) { self.expr(e); } self.exits &= self.closed; self.closed = !0; break; }
                Stmt::Break | Stmt::Continue => { self.closed = !0; break; }
                Stmt::Guard { cond, action } => {
                    self.expr(*cond);
                    let before = self.closed;
                    if let GuardAction::Return(Some(e)) = action { self.expr(*e); }
                    else if matches!(action, GuardAction::Fail(_)) && let Some(&e) = self.arena.fail_payloads.get(&sid) { self.expr(e); }
                    if matches!(action, GuardAction::Return(_) | GuardAction::Fail(_)) { self.exits &= self.closed; }
                    self.closed = before;
                }
                Stmt::If { cond_bind, cond, then_body, elifs, else_body } => self.choices(cond_bind.as_deref(), *cond, then_body, elifs, else_body),
                Stmt::Match { scrut, arms } => self.arms(*scrut, arms),
                Stmt::Expr(e) | Stmt::With(e) => self.expr(*e),
                Stmt::UseBind { name, value } => {
                    self.expr(*value);
                    if self.c.stmt_close.contains_key(&sid) { self.closed |= self.root(*value); }
                    self.bind(name, 0);
                }
                Stmt::DeclVar { name, value, .. } => {
                    if let Some(e) = value { self.expr(*e); }
                    self.bind(name, value.map_or(0, |e| self.root(e)));
                }
                Stmt::Unpack { names, value, .. } => { self.expr(*value); for n in names { self.bind(n, 0); } }
                Stmt::Assign { target, op, value } if target_first(self.arena, indirect_target(self.arena, *target)) => {
                    self.expr(*target);
                    let reserved = self.closed;
                    self.expr(*value);
                    if *op == AssignOp::QQ { self.closed = reserved; }
                }
                Stmt::Assign { target, op, value } => {
                    let before = self.closed;
                    self.expr(*value);
                    // A plain pointer store can still evaluate the RHS first.
                    let rhs = if *op == AssignOp::QQ { 0 } else { self.closed };
                    self.closed = before;
                    match self.arena.get_expr(*target).0 {
                        Expr::Ident(n) if self.c.is_local_expr(*target) => self.bind(n, if *op == AssignOp::Set { self.root(*value) } else { 0 }),
                        Expr::Deref(p) => { self.lost |= self.root(peel_casts(self.arena, *p)); self.expr(*p); }
                        _ => self.expr(*target),
                    }
                    self.closed |= rhs;
                }
                Stmt::IncDec { target, .. } => { self.lost |= self.root(*target); self.expr(*target); }
                Stmt::Trust { body, .. } | Stmt::Defer(body) => self.block(body),
                Stmt::While { bind, cond, body, .. } => {
                    self.expr(*cond);
                    if let Some(n) = bind { self.bind(n, 0); }
                    let before = self.closed;
                    self.block(body);
                    self.closed = before;
                }
                Stmt::ForRange { var, start, end, filter, body, .. } => {
                    self.expr(*start); self.expr(*end); self.bind(var, 0);
                    let before = self.closed;
                    if let Some(e) = filter { self.expr(*e); }
                    self.block(body);
                    self.closed = before;
                }
                Stmt::ForIter { idx_var, var, iter, filter, body, .. } => {
                    self.expr(*iter); self.bind(var, 0);
                    if let Some(n) = idx_var { self.bind(n, 0); }
                    let before = self.closed;
                    if let Some(e) = filter { self.expr(*e); }
                    self.block(body);
                    self.closed = before;
                }
            }
        }
        self.names.truncate(mark);
    }

    fn call(&mut self, id: ExprId, callee: ExprId, args: &[CallArg]) {
        let (f, recv) = match self.c.expr_res.get(&id) {
            Some(ExprRes::MethodCall { recv, func }) => (*func, Some(*recv)),
            Some(ExprRes::Fn(f)) => (*f, None),
            None | Some(ExprRes::Local(_)) => {
                let Some(f) = self.c.known_fn(callee, args.len()) else { return };
                (f, None)
            }
            Some(ExprRes::Builtin(Builtin::DropVal(Some(_)))) => {
                if let Some(a) = args.first() { self.closed |= self.root(a.value); }
                return;
            }
            Some(ExprRes::Builtin(Builtin::Store | Builtin::MemCopy | Builtin::MemZero)) => {
                if let Some(a) = args.first() { self.lost |= self.root(peel_casts(self.arena, a.value)); }
                return;
            }
            _ => return,
        };
        if self.sum.must_close_slot(f, 0) {
            self.closed |= match recv {
                Some(r) => match self.arena.get_expr(r).0 {
                    Expr::Deref(p) if !self.c.is_ty(r, |t| matches!(t, Ty::Ptr { .. })) => self.root(*p),
                    _ => self.root(r),
                },
                None => 1,
            };
        }
        let order = self.c.call_arg_order.get(&id);
        for (i, a) in args.iter().enumerate() {
            let k = order.and_then(|o| o.get(i).copied()).unwrap_or(i);
            if k < 63 && self.sum.must_close_slot(f, k + 1) { self.closed |= self.root(a.value); }
        }
    }

    // Bounds may run before the base. An error in one operand cannot rely on
    // cleanup in another, even when both always run on the successful path.
    fn operands(&mut self, ids: impl IntoIterator<Item = ExprId>) {
        let entry = self.closed;
        let mut all = entry;
        for id in ids {
            self.closed = entry;
            self.expr(id);
            all |= self.closed;
        }
        self.closed = all;
    }

    fn expr(&mut self, id: ExprId) {
        let before = self.closed;
        match self.arena.get_expr(id).0 {
            Expr::Call { callee, args, .. } => {
                self.expr(*callee);
                for a in args { self.expr(a.value); }
                self.call(id, *callee, args);
            }
            Expr::IfExpr { cond_bind, cond, then_body, elifs, else_body } => self.choices(cond_bind.as_deref(), *cond, then_body, elifs, else_body),
            Expr::MatchExpr { scrut, arms } => self.arms(*scrut, arms),
            Expr::Trust { body, .. } => self.block(body),
            Expr::Try(i) => {
                self.expr(*i);
                if self.c.try_can_exit(id, *i) { self.exits &= self.closed; }
            }
            Expr::Catch { inner, arms, propagate } => {
                self.expr(*inner);
                let base = self.closed;
                if *propagate && self.c.catch_has_unhandled(*inner, arms) { self.exits &= base; }
                let mut common = base;
                for arm in arms { common &= self.branch(&arm.body, base); }
                self.closed = common;
            }
            Expr::Lambda { .. } => if let Some(ExprRes::Closure { captures, .. }) = self.c.expr_res.get(&id) {
                for (n, _, _) in captures { self.bind(n, 0); }
            }
            Expr::AddrOf(x) => { self.lost |= self.root(*x); self.expr(*x); }
            Expr::Unary { inner, .. } | Expr::Deref(inner) | Expr::Cast { inner, .. } | Expr::Field { base: inner, .. } => self.expr(*inner),
            Expr::Index { base, idx, .. } => self.operands([*base, *idx]),
            Expr::Slice { base, start, end } => self.operands(std::iter::once(*base).chain(*start).chain(*end)),
            Expr::FStr(parts) => for p in parts { if let FPart::Expr(e, _) = p { self.expr(*e); } }
            Expr::StructLit { fields, .. } => for f in fields { self.expr(f.value); }
            Expr::Binary { lhs, rhs, .. } | Expr::Coalesce { lhs, rhs } => { self.expr(*lhs); self.expr(*rhs); self.closed &= before; }
            Expr::ArrayLit(es) | Expr::ChainedCmp { vals: es, .. } => { for e in es { self.expr(*e); } self.closed &= before; }
            Expr::InList { val, items } => { self.expr(*val); for e in items { self.expr(*e); } self.closed &= before; }
            Expr::GenericRef { base, .. } => self.expr(*base),
            Expr::Int(_) | Expr::Float(_) | Expr::Bool(_) | Expr::Char(_) | Expr::Str(_)
            | Expr::None | Expr::Ident(_) | Expr::DotIdent(_) => {}
        }
        if matches!(self.c.expr_res.get(&id), Some(ExprRes::Const(_) | ExprRes::FloatConst(_) | ExprRes::ConstStr(_) | ExprRes::TypeSize(_) | ExprRes::TypeAlign(_))) {
            self.closed = before;
        }
    }
}
