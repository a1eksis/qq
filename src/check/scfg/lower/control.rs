//! Branch values, lexical bindings and cleanup edges.
use super::*;
use crate::ast::{MatchArm, Pattern};
use crate::check::safety_util::match_is_exhaustive;
use crate::check::patterns::{binding_layout, ignored};

pub(super) enum Dispatch { Catch, Partial, Exhaustive }

#[derive(Clone, Copy)]
struct MatchInput {
    source: u32,
    value: u32,
    temporary: bool,
    projection: Option<(usize, u8)>,
}

// SC_COPY.place is an additional read. A fresh binding has no previous value to read.
pub(super) fn binding(dst: u32, src: u32, moving: bool) -> ScfgOp {
    if moving { op(SC_MOVE).data(dst, src, dst) } else { op(SC_COPY).data(dst, src, SC_NO) }
}

impl<'a> Walker<'a> {
    // Local numbers are unique within the function, including shadowed bindings.
    pub(in crate::check::scfg) fn borrowed_payload(&self, place: u32) -> u8 {
        let Some(p) = self.cfg.places.get(place as usize) else { return 0 };
        if p.root_kind != SC_ROOT_LOCAL { return 0; }
        self.borrowed_payloads.iter().find(|(v, _)| *v == p.root).map_or(0, |&(_, k)| k)
    }

    fn record_payload(&mut self, place: u32, readonly: bool, ty: TyId) -> u8 {
        if let Some(p) = self.cfg.places.get(place as usize) {
            self.borrowed_payloads.push((p.root, if readonly { SC_CONST_PAYLOAD } else { SC_ENUM_PAYLOAD }));
        }
        let mem = self.sig.is_some_and(|f| {
            let effects = if f.is_test { f.inferred_effects } else { f.declared_effects };
            effects.0 & crate::types::Effects::MEM.0 != 0
        });
        if !mem && crate::check::safety::thread::has_interior_mut(&self.c.types, &self.c.program.modules, ty, &mut Vec::new()) {
            return SC_BIND_INTERIOR;
        }
        SC_BIND_PAYLOAD
    }

    // Only a by-value parameter can transfer its sole move field on return.
    pub(super) fn projection_use(&self, id: ExprId, place: u32, returning: bool) -> u8 {
        if !self.facts.moves(self.c.ty_of(id)) { return 0; }
        if matches!(self.c.expr_res.get(&id), Some(ExprRes::Global(_))) { return SC_TAKE_GLOBAL; }
        if matches!(self.c.expr_res.get(&id), Some(ExprRes::Capture(..))) { return SC_TAKE_CAPTURE; }
        if matches!(self.c.expr_res.get(&id), Some(ExprRes::Local(_))) { return self.borrowed_payload(place); }
        if matches!(self.expr(id), Expr::Index { .. } | Expr::Deref(_)) { return SC_TAKE_PLACE; }
        let Some(ExprRes::FieldAccess(s, index)) = self.c.expr_res.get(&id) else {
            return if matches!(self.c.expr_res.get(&id), Some(ExprRes::SelfField(..) | ExprRes::WithField(..))) { SC_TAKE_FIELD } else { 0 };
        };
        let Expr::Field { base, .. } = *self.expr(id) else { return 0 };
        let ty = self.c.ty_of(base);
        if returning && matches!(self.c.expr_res.get(&base), Some(ExprRes::Local(_)))
            && matches!(self.c.types.get(ty), Ty::Struct(_))
            && self.cfg.places.get(place as usize).is_some_and(|p| p.root_kind == SC_ROOT_PARAM
                && p.root > 0 && p.root as usize <= self.params().len())
            && self.facts.flags[ty.0 as usize] & EXPLICIT_CLOSE == 0
            && !is_uninit_struct(&self.c.types, &self.c.program.modules, *s)
            && self.c.types.structs[s.0 as usize].fields.iter().enumerate()
                .all(|(i, f)| i == *index || !self.facts.moves(f.ty)) {
            return SC_RETURN_FIELD;
        }
        SC_TAKE_FIELD
    }

    fn borrowed_optional(&self, id: ExprId) -> bool {
        matches!(*self.expr(id), Expr::Deref(ptr) | Expr::Field { base: ptr, .. }
            if matches!(self.c.types.get(self.c.ty_of(ptr)), Ty::Ptr { is_const: true, .. }))
    }

    pub(super) fn bind_opt(&mut self, name: Option<&'a str>, id: ExprId, val: u32) {
        if let Some(name) = name {
            let p = self.bind(name);
            let ty = self.c.types.unwrap_opt(self.c.ty_of(id)).unwrap_or(self.c.ty_of(id));
            let moving = self.cfg.places.get(val as usize).is_some_and(|p| p.root_kind != SC_ROOT_TEMP);
            let mut bind = binding(p, val, moving);
            if self.borrowed_optional(id) && self.facts.moves(ty) {
                bind.flags = self.record_payload(p, true, ty);
            } else if self.facts.owns(ty) {
                self.locals.push(Local { place: p, ty, stmt: StmtId(SC_NO), managed: false });
            }
            self.expr_op(id, bind);
        }
    }

    pub(super) fn callback_field(&self, id: ExprId) -> bool {
        let Some(&ExprRes::MethodCall { func, .. }) = self.c.expr_res.get(&id) else { return false };
        self.c.fns[func.0 as usize].recv.and_then(|s| self.c.types.owned_invoke(s)) == Some(func)
    }

    // Calling a projected callback borrows its place. Only a branch supplying
    // the temporary owner of that place takes its selected arm by value.
    pub(super) fn computed_receiver(&self, mut id: ExprId) -> bool {
        while let Expr::Cast { inner, .. } | Expr::Try(inner) = *self.expr(id) { id = inner; }
        matches!(self.expr(id), Expr::IfExpr { .. } | Expr::MatchExpr { .. } | Expr::Trust { .. }
            | Expr::Catch { .. } | Expr::Coalesce { .. }) && self.facts.owns(self.c.ty_of(id))
    }

    // Move a named value while the selected source is still in scope.
    fn move_named(&mut self, source: ExprId, val: u32, dst: u32) -> Option<u32> {
        let place = self.source_place(source, val);
        if self.cfg.places.get(place as usize)?.root_kind == SC_ROOT_TEMP { return None; }
        let dst = if dst == SC_NO { self.temp() } else { dst };
        self.expr_op(source, op(SC_MOVE).data(dst, place, SC_NO));
        Some(dst)
    }

    // A cast or the first operand of ? and ?? is evaluated before dispatch.
    pub(super) fn operand(&mut self, source: ExprId, take: bool, returning: bool) -> u32 {
        let val = self.value(source, take, returning, false);
        if take && self.facts.moves(self.c.ty_of(source))
            && !(returning && matches!(self.expr(source), Expr::Field { .. })) {
            return self.move_named(source, val, SC_NO).unwrap_or(val);
        }
        val
    }

    // A cast of a named condition still transfers only on the binding arm.
    pub(super) fn binding_value(&mut self, id: ExprId, bind: bool) -> u32 {
        self.input(id, bind && !matches!(self.expr(id), Expr::Cast { .. }))
    }

    // Identity casts preserve the place that supplies a payload.
    fn binding_base(&mut self, mut id: ExprId, ty: TyId) -> ExprId {
        while let Expr::Cast { inner, .. } = *self.expr(id) && self.c.ty_of(inner) == ty {
            self.cfg.expr_seen |= 1 << expr_kind(self.expr(id));
            id = inner;
        }
        id
    }

    // Resolve a named optional before a binding such as "if x=x" shadows it.
    pub(super) fn optional_value(&mut self, id: ExprId, bind: bool) -> u32 {
        if !bind { return self.expr_value(id); }
        let ty = self.c.ty_of(id);
        let moving = self.facts.moves(ty) && matches!(self.c.types.get(ty), Ty::Opt(_));
        let src = if moving { self.binding_base(id, ty) } else { id };
        let val = self.binding_value(src, !self.borrowed_optional(id));
        if moving && !self.cfg.failed && matches!(self.c.expr_res.get(&src), Some(ExprRes::Local(_))) {
            self.place(src)
        } else { val }
    }

    // Test the destination once. Only the empty arm evaluates and stores the RHS.
    pub(super) fn coalesce_branch(&mut self, sid: StmtId, dst: u32) -> u32 {
        let done = self.cfg.new_block();
        let store = self.cfg.new_block();
        self.stmt_op(sid, jump(done, store).data(SC_NO, dst, SC_NO));
        self.block = store;
        self.temp_base = self.temp_drops.len();
        done
    }

    pub(super) fn coalesce_join(&mut self, sid: StmtId, done: u32, base: usize, keep: u32) {
        // Lvalue temporaries belong to both arms. RHS temporaries belong to the store.
        if self.closed() { self.temp_drops.truncate(self.temp_base); }
        else {
            let span = self.stmt_ref(sid).1;
            self.flush(span, keep);
            self.goto(done, None, span);
        }
        self.temp_base = base;
        self.block = done;
    }

    pub(super) fn branch_value(&mut self, out: Tail, source: ExprId, val: u32) {
        let target = out.origin.map_or(self.ret, |id| self.c.ty_of(id));
        if self.view_target(source, target) {
            let place = self.bind_temp(source, val);
            self.expr_op(source, op(SC_BORROW).data(out.dst, val, place).flag(true));
        } else {
            if out.take && self.facts.moves(target) && !(out.returning && matches!(self.expr(source), Expr::Field { .. }))
                && self.move_named(source, val, out.dst).is_some() { return; }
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

    // Completed operands are live before a fallible sibling, including a
    // temporary call receiver. The failed operand never produced an owner.
    pub(super) fn failed_operand(&mut self, block: u32, id: ExprId, failed: u32) {
        self.block = block;
        self.pending_drops(self.span(id), failed);
        self.cleanup(Mark::default(), Some(id), self.span(id), SC_NO, true);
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
                self.point(origin, span, op(SC_DROP).data(SC_NO, SC_NO, v.place).aux(v.stmt.0).targets(v.ty.0, 0).flag(v.managed));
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
            let place = if let Some(ci) = outer_capture { self.root(SC_ROOT_PARAM, SC_CAPTURE_BASE as u32 + *ci as u32) }
                else if *is_self { self.root(SC_ROOT_PARAM, 0) }
                else { self.local(name) };
            self.expr_op(id, op(SC_BORROW).sub(3).data(dst, place, place).aux(i as u32).flag(true));
        }
    }

    pub(super) fn match_arms(&mut self, site: Result<ExprId, StmtId>, scrut: ExprId, arms: &'a [MatchArm], output: Option<Tail>) {
        let dispatch = if match_is_exhaustive(&self.c.types, self.c.ty_of(scrut), arms) {
            Dispatch::Exhaustive
        } else { Dispatch::Partial };
        self.arms(site, scrut, arms.iter().map(|a| (a.body.as_slice(), Some((&a.pat, a.span)))), dispatch, output);
    }

    pub(super) fn arms(&mut self, site: Result<ExprId, StmtId>, scrut: ExprId,
            mut arms: impl ExactSizeIterator<Item = (&'a [StmtId], Option<(&'a Pattern, Span)>)>, dispatch: Dispatch, output: Option<Tail>) {
        let catch = matches!(dispatch, Dispatch::Catch);
        let input = if catch {
            // A discarded catch may handle an error without writing this iteration's result.
            if self.block != self.cfg.entry && let (Ok(e), Some(out)) = (site, output) {
                self.expr_op(e, op(SC_UNINIT).data(SC_NO, SC_NO, out.dst).flag(true));
            }
            let value = self.input(scrut, output.is_some_and(|o| o.take));
            MatchInput { source: value, value, temporary: false, projection: None }
        } else { self.match_input(scrut, arms.len() != 0) };
        let MatchInput { source, value: val, .. } = input;
        let join = self.cfg.new_block();
        while let Some((body, pattern)) = arms.next() {
            let mark = self.mark();
            let yes = self.cfg.new_block();
            // Exhaustive matches cannot skip all arms. A catch still needs its success edge.
            let no = if arms.len() != 0 || catch { self.cfg.new_block() }
                else if matches!(dispatch, Dispatch::Exhaustive) { yes } else { join };
            let branch = jump(yes, no).data(SC_NO, source, SC_NO).flag(catch);
            match site {
                Ok(e) => self.expr_op(e, branch),
                Err(s) => self.stmt_op(s, branch),
            }
            self.block = yes;
            if let Some((pat, span)) = pattern { self.bind_match_arm(pat, span, scrut, input); }
            self.tail(body, output);
            self.leave_scope(mark, pattern.map_or(self.source_span, |(_, span)| span));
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

    // A discriminant read is not a payload move. Resolve any named place before an arm can shadow it.
    fn match_input(&mut self, id: ExprId, has_arms: bool) -> MatchInput {
        let ty = self.c.ty_of(id);
        let owned = self.facts.moves(ty) && matches!(self.c.types.get(ty), Ty::Enum(_));
        let base = if owned { self.binding_base(id, ty) } else { id };
        if owned && matches!(self.expr(base), Expr::Ident(_) | Expr::Field { .. } | Expr::Deref(_) | Expr::Index { .. }) {
            let value = self.expr_value(base);
            let source = self.source_place(base, value);
            let usage = self.projection_use(base, source, false);
            let projection = if usage == 0 { None }
                else if self.cfg.ops.last().is_some_and(|op| op.kind == SC_COPY && op.origin_expr == base.0 && op.dst == value) {
                    Some((self.cfg.ops.len() - 1, usage))
                } else { self.cfg.failed = true; None };
            return MatchInput { source, value, temporary: false, projection };
        }
        let value = self.binding_value(id, true);
        let temporary = owned && has_arms && !self.cfg.failed && self.temp_drops.last().is_some_and(|&(_, p)| p == value);
        if temporary { self.temp_drops.pop(); }
        MatchInput { source: value, value, temporary, projection: None }
    }

    fn bind_match_arm(&mut self, pat: &'a Pattern, span: Span, scrut: ExprId, input: MatchInput) {
        let MatchInput { source, value, temporary, projection } = input;
        let ty = self.c.ty_of(scrut);
        let Some((eid, borrowed)) = self.c.types.enum_id_of(ty) else { return };
        let en = &self.c.types.enums[eid.0 as usize];
        let first = match pat { Pattern::Or(ps) => ps.first().unwrap_or(pat), _ => pat };
        let takes = !borrowed && binding_layout(first, en).any(|(n, t)| n != "_" && self.facts.moves(t));
        if takes {
            if let Some((index, usage)) = projection {
                // Reject the transfer at the projected read. The enclosing owner stays in place.
                self.cfg.ops[index].flags = usage;
            } else if source != value { self.point(None, span, op(SC_MOVE).data(value, source, value)); }
        }
        for (name, t) in binding_layout(first, en) {
            if name == "_" { continue; }
            let moving = takes && self.facts.moves(t);
            let place = self.bind(name);
            let mut bind = binding(place, value, moving);
            if borrowed && self.facts.moves(t) {
                bind.flags = self.record_payload(place, matches!(self.c.types.get(ty), Ty::Ptr { is_const: true, .. }), t);
            } else if moving && self.facts.owns(t) {
                self.locals.push(Local { place, ty: t, stmt: StmtId(SC_NO), managed: false });
            }
            self.point(None, span, bind);
        }
        // Only a transferring arm owns the ignored siblings. Other arms retain a named enum.
        if takes {
            ignored(pat, en, |_, i, t| {
                if self.facts.owns(t) {
                    let place = self.project(value, SC_PROJ_FIELD, i as u32, scrut);
                    self.point(None, span, op(SC_DROP).sub(2).data(SC_NO, SC_NO, place).aux(SC_NO));
                }
            });
        } else if temporary {
            self.point(None, span, op(SC_DROP).sub(2).data(SC_NO, SC_NO, value).aux(SC_NO));
        }
    }

    pub(super) fn unpack(&mut self, id: StmtId, names: &'a [String], value: ExprId, shadow: bool) -> u32 {
        let keep = self.input(value, true);
        let ty = self.c.ty_of(value);
        let owning = self.facts.owns(ty);
        let fields = match *self.c.types.get(ty) {
            Ty::Struct(sid) => Some(&self.c.types.structs[sid.0 as usize].fields),
            _ => None,
        };
        let base = if owning { self.source_place(value, keep) } else { keep };
        for (i, name) in names.iter().enumerate() {
            if name == "_" {
                if let Some(ft) = fields.and_then(|fs| fs.get(i)).map(|f| f.ty) && self.facts.owns(ft) {
                    let place = self.project(base, SC_PROJ_FIELD, i as u32, value);
                    self.stmt_op(id, op(SC_DROP).sub(2).data(SC_NO, SC_NO, place).aux(value.0).targets(ft.0, 0));
                }
                continue;
            }
            if !shadow && name == "self" && self.receiver_binding() { continue; }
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
    fn match_drops_only_owned_parts_of_the_selected_arm() {
        let cfg = lower_source(concat!(
            "struct Leaf: n uint\nLeaf.close(): _=n\n",
            "enum E: Pair(Leaf,Leaf), One(Leaf), Empty\n",
            "make() E: E.Pair(Leaf{1},Leaf{2})\n",
            "f():\n match make():\n  One(x) | Pair(_,x): _=x.n\n  _: return\n"));
        let drops: Vec<_> = cfg.ops.iter().filter(|o| o.kind == SC_DROP).map(|o| {
            let p = cfg.places[o.place as usize];
            let field = (p.projection_len > 0).then(|| cfg.projections[p.projection_start as usize].value);
            (o.span.line, p.root_kind, field)
        }).collect();
        assert_eq!(drops, [
            (7, SC_ROOT_TEMP, Some(0)), (7, SC_ROOT_LOCAL, None), (8, SC_ROOT_TEMP, None),
        ]);
        let value = cfg.ops.iter().find(|o| o.kind == SC_CALL && o.span.line == 6).unwrap().dst;
        assert!(cfg.ops.iter().filter(|o| o.kind == SC_DROP && o.subkind == 2)
            .all(|o| cfg.places[o.place as usize].root == cfg.places[value as usize].root));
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
