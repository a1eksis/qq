//! Recognize local byte pointers that only cache a buffer and an input string.
use super::*;
use crate::ast::{AssignOp, BinOp};

struct Copy<'a> {
    c: &'a Checked,
    owner: &'a str,
    input: &'a str,
    dst: &'a str,
    src: &'a str,
    site: ExprId,
    bound: bool,
    source: bool,
    found: bool,
    budget: usize,
}

impl Copy<'_> {
    fn local(c: &Checked, e: ExprId) -> Option<&str> {
        match c.expr_res.get(&e) {
            Some(ExprRes::Local(name)) if matches!(c.program.arena.get_expr(e).0, Expr::Ident(_)) => Some(name),
            _ => None,
        }
    }

    fn pointer(c: &Checked, mut e: ExprId) -> Option<ExprId> {
        for _ in 0..16 {
            if !matches!(c.types.get(c.ty_of(e)), Ty::Ptr { inner, .. } if *inner == c.types.u8_) { return None; }
            match *c.program.arena.get_expr(e).0 {
                Expr::Binary { op: BinOp::Add | BinOp::Sub, lhs, rhs } if c.types.is_int(c.ty_of(rhs)) => e = lhs,
                Expr::Ident(_) => return Some(e),
                _ => return None,
            }
        }
        None
    }

    fn init(&self, e: ExprId, input: bool) -> bool {
        let c = self.c;
        let e = match *c.program.arena.get_expr(e).0 {
            Expr::Cast { inner, .. } if input && matches!(c.types.get(c.ty_of(e)), Ty::Ptr { inner, is_const: true } if *inner == c.types.u8_) => inner,
            _ => e,
        };
        let Expr::Field { base, ref name } = *c.program.arena.get_expr(e).0 else { return false };
        if name != "ptr" { return false; }
        if input {
            Self::local(c, base) == Some(self.input) && matches!(c.expr_res.get(&e), Some(ExprRes::SlicePtr))
        } else {
            Self::local(c, base) == Some(self.owner) && matches!(c.expr_res.get(&e), Some(ExprRes::FieldAccess(_, 0)))
        }
    }

    fn offset(&mut self, mut e: ExprId, name: &str, depth: usize) -> bool {
        let c = self.c;
        let Some(base) = Self::pointer(c, e) else { return false };
        if Self::local(c, base) != Some(name) { return false; }
        while e != base {
            let Expr::Binary { lhs, rhs, .. } = *c.program.arena.get_expr(e).0 else { return false };
            if !self.read(rhs, depth + 1) { return false; }
            e = lhs;
        }
        true
    }

    fn branches(&mut self, p: IfParts<'_>, depth: usize) -> bool {
        p.cond_bind.is_none() && self.read(p.cond, depth)
            && self.block(p.then_body, depth, false)
            && p.elifs.iter().all(|(bind, cond, body)| bind.is_none() && self.read(*cond, depth) && self.block(body, depth, false))
            && self.block(p.else_body, depth, false)
    }

    fn read(&mut self, id: ExprId, depth: usize) -> bool {
        if depth > 32 || self.budget == 0 { return false; }
        self.budget -= 1;
        let c = self.c;
        let next = depth + 1;
        match c.program.arena.get_expr(id).0 {
            Expr::Int(_) | Expr::Char(_) | Expr::Bool(_) | Expr::Str(_) => true,
            Expr::Ident(_) => !matches!(Self::local(c, id), Some(n) if n == self.owner || (self.bound && n == self.dst)),
            Expr::Field { base, name } if Self::local(c, *base) == Some(self.owner) => matches!(name.as_str(), "len" | "cap"),
            Expr::Field { base, .. } | Expr::Unary { inner: base, .. } | Expr::Cast { inner: base, .. } => self.read(*base, next),
            Expr::Binary { lhs, rhs, .. } | Expr::Index { base: lhs, idx: rhs, .. } => self.read(*lhs, next) && self.read(*rhs, next),
            Expr::ChainedCmp { vals, .. } => vals.iter().all(|&e| self.read(e, next)),
            Expr::IfExpr { cond_bind, cond, then_body, elifs, else_body } =>
                self.branches(IfParts { cond_bind, cond: *cond, then_body, elifs, else_body }, next),
            Expr::Call { args, .. } => matches!(resolved_call(c, id.0), Some(ExprRes::Fn(_) | ExprRes::Builtin(Builtin::Rt(crate::mir::RuntimeFn::Ctz))))
                && args.iter().all(|a| self.read(a.value, next)),
            _ => false,
        }
    }

    fn assignment(&mut self, target: ExprId, op: AssignOp, value: ExprId, depth: usize, top: bool) -> bool {
        let c = self.c;
        match c.program.arena.get_expr(target).0 {
            Expr::Ident(n) if n == self.dst && (top || self.bound) => {
                if op != AssignOp::Set || Self::local(c, target).is_none() || !self.init(value, false) { return false; }
                self.bound = true;
                true
            }
            Expr::Ident(n) if n == self.src && (top || self.source) => {
                if op != AssignOp::Set || self.source || Self::local(c, target).is_none() || !self.init(value, true) { return false; }
                self.source = true;
                true
            }
            // A name introduced in a sibling block does not bind this copy.
            Expr::Ident(n) => (n == "_" || Self::local(c, target).is_some())
                && n != self.owner && n != self.input && (depth != 1 || (n != self.dst && n != self.src))
                && self.read(value, depth),
            Expr::Field { base, name } => name == "len" && Self::local(c, *base) == Some(self.owner) && self.read(value, depth),
            Expr::Index { base, idx, .. } => self.bound && Self::local(c, *base) == Some(self.dst)
                && self.read(*idx, depth) && self.read(value, depth),
            _ => false,
        }
    }

    fn statement_expr(&mut self, id: ExprId, next: Option<StmtId>, depth: usize) -> bool {
        let c = self.c;
        let Expr::Call { callee, args, .. } = c.program.arena.get_expr(id).0 else { return self.read(id, depth) };
        if matches!(resolved_call(c, id.0), Some(ExprRes::Builtin(Builtin::MemCopy))) {
            let [d, s, n] = args.as_slice() else { return false };
            if !self.bound || !self.source || !self.offset(d.value, self.dst, depth)
                || !self.offset(s.value, self.src, depth) || !self.read(n.value, depth) { return false; }
            self.found |= d.value == self.site;
            return true;
        }
        if let Expr::Field { base, name } = c.program.arena.get_expr(*callee).0
            && Self::local(c, *base) == Some(self.owner) {
            let Some(fid) = direct_call_id(c, id.0) else { return false };
            let f = &c.fns[fid as usize];
            let Some((sid, _, _)) = c.vec_buf_elem(c.ty_of(*base)) else { return false };
            if name != "reserve" || f.recv != Some(sid) || f.module != c.types.structs[sid.0 as usize].module
                || args.len() != 1 || !self.read(args[0].value, depth) { return false; }
            return !self.bound || next.is_some_and(|sid| matches!(c.program.arena.get_stmt(sid).0,
                Stmt::Assign { target, .. } if Self::local(c, *target) == Some(self.dst)));
        }
        self.read(id, depth)
    }

    fn block(&mut self, body: &[StmtId], depth: usize, top: bool) -> bool {
        if depth > 32 || body.len() > self.budget { return false; }
        self.budget -= body.len();
        let c = self.c;
        let d = depth + 1;
        for (i, &sid) in body.iter().enumerate() {
            let ok = match c.program.arena.get_stmt(sid).0 {
                Stmt::Assign { target, op, value } => self.assignment(*target, *op, *value, d, top),
                Stmt::Expr(e) => self.statement_expr(*e, body.get(i + 1).copied(), d),
                Stmt::Break | Stmt::Continue | Stmt::Return(None) => true,
                Stmt::IncDec { target, .. } => is_scalar(c, c.ty_of(*target)) && self.read(*target, d),
                Stmt::If { cond_bind, cond, then_body, elifs, else_body } =>
                    self.branches(IfParts { cond_bind, cond: *cond, then_body, elifs, else_body }, d),
                Stmt::While { bind: None, cond, invs, body } =>
                    invs.is_empty() && self.read(*cond, d) && self.block(body, d, false),
                Stmt::Trust { body, .. } if depth == 0 => return self.block(body, d, true) && self.found,
                _ => false,
            };
            if !ok { return false; }
        }
        true
    }
}

// Check all writes in the lexical block before publishing a summary edge.
// A later reassignment on a loop back edge can reach an earlier copy.
pub(super) fn local_bytes(w: &Walk<'_>, dest: ExprId, source: ExprId) -> bool {
    let c = w.c;
    let Some(d) = Copy::pointer(c, dest).and_then(|e| Copy::local(c, e)) else { return false };
    let Some(s) = Copy::pointer(c, source).and_then(|e| Copy::local(c, e)) else { return false };
    if d == s || w.sig.recv.is_some() || w.sig.recv_enum.is_some() { return false; }
    let Some((id, _, reqs, ensures, body)) = c.fn_bodies.get(w.fid as usize) else { return false };
    if id.0 != w.fid || !reqs.is_empty() || !ensures.is_empty() { return false; }
    let (mut owner, mut input) = (None, None);
    for (name, ty, _) in &w.sig.params {
        if name == d || name == s { return false; }
        if *ty == c.types.str_ && input.is_none() { input = Some(name.as_str()); }
        else if owner.is_none() && c.is_str_buf_ty(*ty) && matches!(c.types.get(*ty), Ty::Ptr { is_const: false, .. }) {
            owner = Some(name.as_str());
        } else if !is_scalar(c, *ty) { return false; }
    }
    let (Some(owner), Some(input)) = (owner, input) else { return false };
    let mut proof = Copy { c, owner, input, dst: d, src: s, site: dest, bound: false, source: false, found: false, budget: 512 };
    proof.block(body, 0, false) && proof.found
}
