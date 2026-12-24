//! Branch values, lexical bindings and cleanup edges.
use super::*;
use crate::ast::Pattern;

impl<'a> Walker<'a> {
    pub(super) fn branch_value(&mut self, out: Tail, source: ExprId, val: u32) {
        let target = out.origin.map_or(self.ret, |id| self.c.ty_of(id));
        if self.view_target(source, target) {
            let place = self.bind_temp(source, val);
            self.expr_op(source, op(SC_BORROW).data(out.dst, val, place).flag(true));
        } else {
            // A moved result keeps the owner. A borrowed result still needs the
            // source temporary until its surrounding statement has finished.
            if self.facts.owns(target) { self.consume_temp(val); }
            let copy = op(SC_COPY).data(out.dst, val, SC_NO);
            if let Some(id) = out.origin { self.expr_op(id, copy); }
            else { self.point(None, self.span(source), copy); }
        }
    }

    pub(super) fn leave_scope(&mut self, mark: Mark, span: Span) {
        if !self.closed() { self.cleanup(mark, None, span, SC_NO, false); }
        self.defers.truncate(mark.defers);
        self.locals.truncate(mark.locals);
        self.bindings.truncate(mark.bindings);
    }

    // Early exits emit cleanup for this edge. Sibling paths still see the lexical scope.
    pub(in crate::check::scfg) fn cleanup(&mut self, mark: Mark, origin: Option<ExprId>, span: Span, skip: u32, restore: bool) {
        let mut saved = Vec::new();
        while self.defers.len() > mark.defers {
            let mut d = self.defers.pop().unwrap();
            std::mem::swap(&mut self.bindings, &mut d.bindings);
            self.stmt_op(d.stmt, op(SC_DROP).sub(1).targets(d.body.len() as u32, 0));
            self.stmts(d.body);
            std::mem::swap(&mut self.bindings, &mut d.bindings);
            if restore { saved.push(d); }
        }
        self.defers.extend(saved.into_iter().rev());
        for i in (mark.locals..self.locals.len()).rev() {
            let v = &self.locals[i];
            let moved = self.cfg.places.get(skip as usize).zip(self.cfg.places.get(v.place as usize))
                .is_some_and(|(a, b)| a.root_kind == b.root_kind && a.root == b.root);
            if !moved && self.facts.owns(v.ty) {
                self.point(origin, span, op(SC_DROP).data(SC_NO, SC_NO, v.place).aux(v.stmt.0).flag(v.managed));
            }
        }
    }

    pub(in crate::check::scfg) fn receiver_binding(&self) -> bool {
        !self.bindings.iter().any(|(name, _)| *name == "self")
            && self.sig.is_some_and(|sig| sig.recv.is_some() || sig.recv_enum.is_some()
                || self.facts.receiver_closures.contains(&sig.id))
    }

    pub(super) fn lambda_captures(&mut self, id: ExprId, dst: u32) {
        let Some(ExprRes::Closure { captures, .. }) = self.c.expr_res.get(&id) else { return };
        for (i, (name, outer_capture, is_self)) in captures.iter().enumerate() {
            let place = if *is_self { self.root(SC_ROOT_PARAM, 0) }
                else if let Some(ci) = outer_capture { self.root(SC_ROOT_PARAM, 100_000 + *ci as u32) }
                else { self.local(name) };
            self.expr_op(id, op(SC_BORROW).sub(3).data(dst, place, place).aux(i as u32).flag(true));
        }
    }

    pub(super) fn arms(&mut self, site: Result<ExprId, StmtId>, scrut: ExprId,
            mut arms: impl ExactSizeIterator<Item = (&'a [StmtId], Option<(&'a Pattern, Span)>)>, catch: bool, output: Option<Tail>) {
        let val = self.expr_value(scrut);
        let join = self.cfg.new_block();
        while let Some((body, pattern)) = arms.next() {
            let mark = self.mark();
            let yes = self.cfg.new_block();
            let no = if !catch && arms.len() == 0 { join } else { self.cfg.new_block() };
            let branch = jump(yes, no).data(SC_NO, val, SC_NO).flag(catch);
            match site {
                Ok(e) => self.expr_op(e, branch),
                Err(s) => self.stmt_op(s, branch),
            }
            self.block = yes;
            if let Some((pat, span)) = pattern { self.bind_match_arm(scrut, pat, span, val); }
            self.tail(body, output);
            self.leave_scope(mark, self.source_span);
            match site {
                Ok(e) => self.expr_goto(join, e),
                Err(s) if !self.closed() => self.goto(join, None, self.stmt_ref(s).1),
                _ => {}
            }
            self.block = no;
        }
        // Only the success edge carries the fallible call's result. Each handled error has its own tail.
        if catch && let (Ok(e), Some(out)) = (site, output) {
            self.branch_value(out, scrut, val);
            self.expr_goto(join, e);
        }
        self.block = join;
    }

    fn bind_match_arm(&mut self, scrut: ExprId, pat: &'a Pattern, span: Span, value: u32) {
        let pat = match pat { Pattern::Or(ps) => ps.first().unwrap_or(pat), _ => pat };
        if let Pattern::Variant { name: vname, binds, .. } = pat {
            let owned_fields = match *self.c.types.get(self.c.ty_of(scrut)) {
                Ty::Enum(eid) => self.c.types.enums[eid.0 as usize].variant_index(vname)
                    .map(|vi| &self.c.types.enums[eid.0 as usize].variants[vi].fields),
                _ => None,
            };
            for (i, name) in binds.iter().enumerate() {
                if name == "_" { continue; }
                let place = self.bind(name);
                if let Some(ty) = owned_fields.and_then(|fs| fs.get(i)).map(|f| f.1)
                    && self.facts.owns(ty) {
                    self.locals.push(Local { place, ty, stmt: StmtId(SC_NO), managed: false });
                }
                self.point(None, span, op(SC_COPY).data(place, value, place));
            }
        }
    }
    pub(super) fn unpack(&mut self, id: StmtId, names: &'a [String], value: ExprId, shadow: bool) -> u32 {
        let keep = self.expr_value(value);
        let ty = self.c.ty_of(value);
        let owning = self.facts.owns(ty);
        let fields = match *self.c.types.get(ty) {
            Ty::Struct(sid) => Some(&self.c.types.structs[sid.0 as usize].fields),
            _ => None,
        };
        let base = if owning { self.source_place(value, keep) } else { keep };
        for (i, name) in names.iter().enumerate() {
            if name == "_" || !shadow && name == "self" && self.receiver_binding() { continue; }
            let before = self.bindings.len();
            let p = if shadow { self.bind(name) } else { self.local(name) };
            let fresh = self.bindings.len() != before;
            if fresh && let Some(ft) = fields.and_then(|fs| fs.get(i)).map(|f| f.ty) && self.facts.owns(ft) {
                self.locals.push(Local { place: p, ty: ft, stmt: id, managed: false });
            }
            let src = self.project(base, SC_PROJ_FIELD, i as u32, value);
            self.stmt_op(id, op(SC_MOVE).sub(1).data(p, src, p).aux(i as u32));
        }
        if owning && self.cfg.places.get(base as usize).is_some_and(|p| p.root_kind != SC_ROOT_TEMP) {
            self.stmt_op(id, op(SC_MOVE).sub(1).data(SC_NO, base, SC_NO).aux(SC_NO));
        }
        keep
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::{Arena, Program};
    use crate::span::DiagBag;

    fn lower_source(src: &str) -> Scfg {
        let mut sm = SourceMap::new();
        let file = sm.add("test.qq", None, src.into());
        let mut diags = DiagBag::default();
        let mut arena = Arena::default();
        let tokens = crate::lexer::lex(file, src, &mut diags);
        let module = crate::parser::parse_module("test".into(), file, &tokens, &mut arena, &mut diags);
        let c = crate::check::check(Program { arena, modules: vec![module] }, &sm, &mut diags);
        assert!(!diags.has_errors(), "{}", diags.render_json(&sm));
        let sig = c.fns.iter().find(|f| f.name == "f").unwrap();
        let (_, _, _, _, body) = c.fn_bodies.iter().find(|(id, ..)| *id == sig.id).unwrap();
        let facts = Facts::new(&c);
        let cfg = lower_fn(&c, &sm, &facts, sig, body);
        assert!(!cfg.failed);
        cfg
    }

    #[test]
    fn final_elif_preserves_continuation() {
        let cfg = lower_source("f(a,b bool) uint:\n if a: return 1\n elif b: return 2\n return 3\n");
        let returns: Vec<_> = cfg.ops.iter().filter(|op| op.kind == SC_EXIT && op.subkind == SC_RETURN)
            .map(|op| op.span.line).collect();
        assert_eq!(returns, [2, 3, 4]);
    }

    #[test]
    fn aggregate_initialization_consumes_owned_temporaries() {
        let cfg = lower_source(concat!("struct Owner: n uint\nOwner.close(): _=n\n",
            "struct Pair: a Owner, b Owner\nf() { use p=Pair{Owner{1},Owner{2}} }\n"));
        let drops: Vec<_> = cfg.ops.iter().filter(|op| op.kind == SC_DROP).collect();
        assert_eq!(drops.len(), 1);
        assert_eq!(drops[0].subkind, 0);
        assert_eq!(cfg.places[drops[0].place as usize].root_kind, SC_ROOT_LOCAL);
    }

    #[test]
    fn unpack_reuses_existing_local_places() {
        let cfg = lower_source("f() uint:\n x=1\n y=2\n x,y=(3,4)\n x+y\n");
        let roots = |line| cfg.ops.iter().filter(|op| op.span.line == line && op.place != SC_NO)
            .map(|op| { let p = cfg.places[op.place as usize]; (p.root_kind, p.root) }).collect::<Vec<_>>();
        let declared: Vec<_> = roots(2).into_iter().chain(roots(3)).collect();
        assert_eq!(declared.len(), 2);
        assert_eq!(roots(4), declared);
    }

    #[test]
    fn unpack_reuses_parameter_place() {
        for name in ["x", "self"] {
            let cfg = lower_source(&format!("f({name} uint) uint:\n {name},y=(2,3)\n {name}+y\n"));
            let assigned: Vec<_> = cfg.ops.iter().filter(|op| op.kind == SC_MOVE && op.subkind == 1)
                .map(|op| { let p = cfg.places[op.dst as usize]; (p.root_kind, p.root) }).collect();
            assert_eq!(assigned, [(SC_ROOT_PARAM, 1), (SC_ROOT_LOCAL, 1)]);
        }
    }

    #[test]
    fn receiver_shadow_unpacks_into_existing_local() {
        let cfg = lower_source("struct R: n uint\nR.f() uint:\n self uint=2\n value uint=3\n self,value=(4,5)\n self+value\n");
        let assigned: Vec<_> = cfg.ops.iter().filter(|op| op.kind == SC_MOVE && op.subkind == 1)
            .map(|op| { let p = cfg.places[op.dst as usize]; (p.root_kind, p.root) }).collect();
        assert_eq!(assigned, [(SC_ROOT_LOCAL, 0), (SC_ROOT_LOCAL, 1)]);
    }

    #[test]
    fn lambda_records_each_local_and_parameter_capture() {
        let cfg = lower_source("gate(keep Fn() uint) uint: keep()\nf(p uint) uint:\n x=1\n gate(|| x+p)\n");
        let captures: Vec<_> = cfg.ops.iter().filter(|op| op.kind == SC_BORROW && op.subkind == 3).collect();
        let roots: Vec<_> = captures.iter().map(|op| {
            let place = cfg.places[op.place as usize];
            (place.root_kind, place.root)
        }).collect();
        assert_eq!(roots, [(SC_ROOT_LOCAL, 1), (SC_ROOT_PARAM, 1)]);
        assert_eq!(captures[0].dst, captures[1].dst);
        assert_eq!(captures[0].origin_expr, captures[1].origin_expr);
    }

}
