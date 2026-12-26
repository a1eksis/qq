//! Typed inputs, places and call operands for the shadow Safety CFG.
mod ir;
mod args;
mod lower;
mod global;
#[cfg(test)]
mod dropval_tests;
mod cleanup;
pub(super) mod drop_effects;
pub(super) mod summary;
mod summary_ast;
mod solve;
pub(crate) mod smoke;
pub(crate) mod cutover;
#[cfg(test)]
mod facts_tests;

use super::{Checked, ExprRes, FnSig, lambda::send_container_args};
use super::safety::thread::{is_interior_mut_struct, is_uninit_struct};
use crate::ast::{AssignOp, BinOp, CallArg, Expr, ExprId, Stmt, StmtId};
use crate::span::{SourceMap, Span};
use crate::types::{Ty, TyId};
use ir::*;
use global::lower_global;

// Propagate ownership, Send and view facts once per program.
const OWN: u8 = 8;
// This bit stays on the declaring type even when ownership propagates to a container.
const EXPLICIT_CLOSE: u8 = 4;
// Cell and Uninit can require moves without an implicit destructor.
const MOVE: u8 = 16;
const SEND: u8 = 32;
const ESCAPE: u8 = 64;

pub(super) struct Facts {
    pub(super) const_validation: bool,
    flags: Vec<u8>,
    cleanup: solve::drop_mut::Cleanup,
    non_owning_receivers: Vec<bool>,
    declared_close: Vec<bool>,
    receiver_closures: super::fx::FxSet<super::FnId>,
}

impl Facts {
    pub(super) fn new(c: &Checked) -> Self {
        let (types, modules) = (&c.types, &c.program.modules);
        let templates: super::fx::FxSet<_> = modules.iter().enumerate().flat_map(|(mi, module)| {
            module.decls.iter().filter_map(move |decl| match decl {
                crate::ast::Decl::Fn(f) if f.name == "close" && f.params.is_empty() => f.recv.as_deref().map(|recv| (mi, recv)),
                _ => None,
            })
        }).collect();
        let declared = |module, name: &str, origin: &Option<(usize, String, Vec<TyId>)>| {
            let key = origin.as_ref().map_or((module, name), |(mi, template, _)| (*mi, template.as_str()));
            templates.contains(&key)
        };
        let mut closes: Vec<_> = types.structs.iter().map(|s| declared(s.module, &s.name, &s.generic_origin))
            .chain(types.enums.iter().map(|e| declared(e.module, &e.name, &e.generic_origin))).collect();
        // Implicit receiver assignment uses concrete zero-argument close methods.
        let mut non_owning_receivers = vec![true; types.structs.len()];
        for f in &c.fns {
            if f.name == "close" && f.params.is_empty() {
                if let Some(s) = f.recv { closes[s.0 as usize] = true; non_owning_receivers[s.0 as usize] = false; }
                if let Some(e) = f.recv_enum { closes[types.structs.len() + e.0 as usize] = true; }
            }
        }
        let mut flags = vec![0; types.tys.len()];
        let mut parents = vec![Vec::new(); flags.len()];
        let mut queue = Vec::new();
        for (i, ty) in types.tys.iter().enumerate() {
            let id = TyId(i as u32);
            let mut edge = |child: TyId, mask| parents[child.0 as usize].push((i, mask));
            if super::layout::value_node(types, id, false).is_some_and(|n| closes[n]) { flags[i] |= OWN | MOVE | EXPLICIT_CLOSE; }
            if send_container_args(types, modules, id).is_some() { flags[i] |= SEND; }
            if matches!(ty, Ty::Ptr { .. } | Ty::Slice { .. } | Ty::Str | Ty::Bytes | Ty::Iface(_) | Ty::Closure { .. }) {
                flags[i] |= ESCAPE;
            }
            match *ty {
                Ty::Struct(s) => {
                    if is_interior_mut_struct(types, modules, s) { flags[i] |= SEND | MOVE; }
                    let mut mask = if is_uninit_struct(types, modules, s) { MOVE | SEND } else { OWN | MOVE | SEND };
                    if types.erased_signature(id).is_none() { mask |= ESCAPE; }
                    for field in &types.structs[s.0 as usize].fields { edge(field.ty, mask); }
                }
                Ty::Enum(e) => {
                    for variant in &types.enums[e.0 as usize].variants {
                        for (_, t, _) in &variant.fields { edge(*t, OWN | MOVE | SEND | ESCAPE); }
                    }
                }
                Ty::Opt(t) | Ty::Array { inner: t, len: 1.. } => edge(t, OWN | MOVE | SEND | ESCAPE),
                Ty::Array { inner, len: 0 } => edge(inner, SEND | ESCAPE),
                Ty::Ptr { inner, .. } | Ty::Slice { inner, .. } => edge(inner, SEND),
                _ => {}
            }
            if flags[i] != 0 { queue.push(i); }
        }
        while let Some(child) = queue.pop() {
            for &(parent, mask) in &parents[child] {
                let added = flags[child] & mask & !flags[parent];
                if added != 0 { flags[parent] |= added; queue.push(parent); }
            }
        }
        for (record, non_owning) in types.structs.iter().zip(&mut non_owning_receivers) {
            *non_owning &= record.fields.iter().all(|f| flags[f.ty.0 as usize] & OWN == 0);
        }
        let receiver_closures = c.expr_res.values().filter_map(|res| match res {
            ExprRes::Closure { thunk, captures } if captures.iter().any(|c| c.2) => Some(*thunk),
            _ => None,
        }).collect();
        Self { flags, cleanup: solve::drop_mut::Cleanup::new(c), receiver_closures, non_owning_receivers, declared_close: closes, const_validation: false }
    }

    fn non_owning_receiver(&self, sid: crate::types::StructId) -> bool { self.non_owning_receivers[sid.0 as usize] }
    pub(super) fn moves(&self, ty: TyId) -> bool { ty != super::fx::NO_TY && self.flags[ty.0 as usize] & MOVE != 0 }
    fn owns(&self, ty: TyId) -> bool { self.flags[ty.0 as usize] & OWN != 0 }
    fn send(&self, ty: TyId) -> bool { self.flags[ty.0 as usize] & SEND != 0 }
    fn escape(&self, ty: TyId) -> bool { ty != super::fx::NO_TY && self.flags[ty.0 as usize] & ESCAPE != 0 }
}

#[derive(Clone, Copy, Default)]
struct Mark { defers: usize, locals: usize, bindings: usize }

#[derive(Clone, Copy)]
struct LoopMark { brk: u32, cont: u32, mark: Mark }

struct Local { place: u32, ty: TyId, stmt: StmtId, managed: bool }
struct Defer<'a> { stmt: StmtId, body: &'a [StmtId], bindings: Vec<(&'a str, u32)> }

struct Walker<'a> {
    c: &'a Checked,
    sm: &'a SourceMap,
    facts: &'a Facts,
    sig: Option<&'a FnSig>,
    source_span: Span,
    ret: TyId,
    cfg: Scfg,
    block: u32,
    depth: u32,
    next_temp: u32,
    defers: Vec<Defer<'a>>,
    loops: Vec<LoopMark>,
    locals: Vec<Local>,
    bindings: Vec<(&'a str, u32)>,
    generations: Vec<u32>,
    borrowed_payloads: Vec<(u32, u8)>,
    temp_drops: Vec<(ExprId, u32)>,
    temp_base: usize,
}

impl<'a> Walker<'a> {
    fn expr(&self, id: ExprId) -> &'a Expr { self.c.program.arena.get_expr(id).0 }
    fn span(&self, id: ExprId) -> Span { self.c.program.arena.get_expr(id).1 }
    fn stmt_ref(&self, id: StmtId) -> (&'a Stmt, Span) { self.c.program.arena.get_stmt(id) }
    fn closed(&self) -> bool { self.cfg.failed || self.cfg.blocks[self.block as usize].closed }
    fn mark(&self) -> Mark {
        Mark { defers: self.defers.len(), locals: self.locals.len(), bindings: self.bindings.len() }
    }
    fn record(&mut self, origin: Option<ExprId>, span: Span, mut op: ScfgOp) {
        if self.cfg.ops.len() >= SC_MAX_OPS { self.cfg.failed = true; return; }
        let (line, col) = self.sm.get(span.file).line_byte_col(span.start);
        op.block = self.block;
        op.origin_expr = origin.map_or(SC_NO, |id| id.0);
        op.span = ScfgSpan::from_span(span, line, col);
        if op.kind == SC_EXIT && op.subkind == SC_BRANCH { self.cfg.blocks[self.block as usize].in_expression = self.depth != 0; }
        self.cfg.record(op);
    }
    fn point(&mut self, origin: Option<ExprId>, span: Span, op: ScfgOp) {
        self.record(origin, Span { end: 0, ..span }, op);
    }
    fn expr_op(&mut self, id: ExprId, op: ScfgOp) {
        let span = self.span(id);
        // Selfhost stores an end for parsed calls. Synthesized nodes carry a start only.
        if matches!(self.expr(id), Expr::Call { .. }) {
            self.record(Some(id), span, op);
        } else {
            self.point(Some(id), span, op);
        }
    }
    fn stmt_op(&mut self, id: StmtId, op: ScfgOp) {
        let (st, span) = self.stmt_ref(id);
        let origin = match st {
            Stmt::Expr(e) | Stmt::Guard { cond: e, .. } | Stmt::While { cond: e, .. }
            | Stmt::Match { scrut: e, .. } | Stmt::With(e) | Stmt::UseBind { value: e, .. }
            | Stmt::If { cond: e, .. } | Stmt::Assign { value: e, .. } | Stmt::IncDec { target: e, .. }
            | Stmt::ForRange { start: e, .. } | Stmt::ForIter { iter: e, .. }
            | Stmt::Unpack { value: e, .. } => Some(*e),
            Stmt::Return(v) | Stmt::DeclVar { value: v, .. } => *v,
            _ => None,
        };
        self.point(origin, span, op);
    }
    fn goto(&mut self, target: u32, origin: Option<ExprId>, span: Span) {
        self.point(origin, span, jump(target, target).aux(SC_NO));
    }
    fn expr_goto(&mut self, target: u32, id: ExprId) {
        if !self.closed() { self.goto(target, Some(id), self.span(id)); }
    }
    fn root(&mut self, root_kind: u8, root: u32) -> u32 {
        let generation = if root_kind == SC_ROOT_LOCAL { self.generations[root as usize] } else { 0 };
        self.cfg.add_place(ScfgPlace { root_kind, root, generation, ..ScfgPlace::default() })
    }
    fn temp(&mut self) -> u32 {
        let id = self.next_temp;
        if id > 0x00ff_ffff { self.cfg.failed = true; return SC_NO; }
        self.next_temp += 1;
        self.root(SC_ROOT_TEMP, id)
    }
    fn bind(&mut self, name: &'a str) -> u32 {
        let id = self.generations.len() as u32;
        self.generations.push(0);
        self.bindings.push((name, id));
        self.root(SC_ROOT_LOCAL, id)
    }
    fn local(&mut self, name: &'a str) -> u32 {
        if name == "self" && self.receiver_binding() { return self.root(SC_ROOT_PARAM, 0); }
        if let Some(&(_, id)) = self.bindings.iter().rev().find(|(n, _)| *n == name) {
            return self.root(SC_ROOT_LOCAL, id);
        }
        if let Some(i) = self.params().iter().position(|p| p.0 == name) {
            return self.root(SC_ROOT_PARAM, i as u32 + 1);
        }
        self.bind(name)
    }
    fn next_generation(&mut self, place: u32, src: u32, moved: bool) -> u32 {
        let Some(p) = self.cfg.places.get(place as usize).copied() else { return place };
        if p.root_kind != SC_ROOT_LOCAL { return place; }
        let generation = &mut self.generations[p.root as usize];
        *generation = match self.cfg.places.get(src as usize) {
            Some(src) if moved => src.generation,
            _ => generation.wrapping_add(1),
        };
        self.cfg.add_place(ScfgPlace { generation: *generation, ..p })
    }
    fn project(&mut self, base: u32, kind: u8, value: u32, id: ExprId) -> u32 {
        self.cfg.project(base, ScfgProjection { kind, value, origin_expr: id.0 })
    }
    fn place(&mut self, id: ExprId) -> u32 {
        let place = self.resolved_place(id);
        self.cfg.expr_places.insert(id.0, place);
        place
    }
    fn resolved_place(&mut self, id: ExprId) -> u32 {
        let res = self.c.expr_res.get(&id);
        if let Some(ExprRes::ConstArray(index)) = res { return self.root(SC_ROOT_CONST, *index); }
        match self.expr(id) {
            Expr::Ident(_) => match res {
                Some(ExprRes::Global(g)) => self.root(SC_ROOT_GLOBAL, g.0),
                Some(ExprRes::Local(name)) => self.local(name),
                Some(ExprRes::Capture(i, _)) => self.root(SC_ROOT_PARAM, SC_CAPTURE_BASE as u32 + *i as u32),
                Some(ExprRes::SelfField(_, f)) => {
                    let base = self.root(SC_ROOT_PARAM, 0);
                    self.project(base, SC_PROJ_FIELD, *f as u32, id)
                }
                Some(ExprRes::WithField(name, sid, f)) => {
                    let base = self.with_field_base(name, *sid);
                    self.project(base, SC_PROJ_FIELD, *f as u32, id)
                }
                _ => self.root(SC_ROOT_TEMP, id.0),
            },
            Expr::Field { base, .. } => {
                let p = self.place(*base);
                let field = match res { Some(ExprRes::FieldAccess(_, i)) => *i as u32, _ => 0 };
                self.project(p, SC_PROJ_FIELD, field, id)
            }
            Expr::Deref(base) => {
                let p = self.place(*base);
                self.project(p, SC_PROJ_DEREF, 0, id)
            }
            Expr::Index { base, idx, .. } => {
                let p = self.place(*base);
                self.project(p, SC_PROJ_INDEX, idx.0, id)
            }
            _ => self.root(SC_ROOT_TEMP, id.0),
        }
    }
    // A field or fixed-array element borrows its evaluated aggregate until cleanup.
    // Crossing a pointer or slice selects separate backing storage.
    fn projected_owner(&mut self, id: ExprId, place: u32, value: u32) -> u32 {
        if !self.facts.owns(self.c.ty_of(id)) || self.temp_drops.is_empty() { return value; }
        let place = if place == SC_NO { self.place(id) } else { place };
        let Some(p) = self.cfg.places.get(place as usize).copied() else { return value };
        if p.root_kind != SC_ROOT_TEMP || p.projection_len == 0 { return value; }
        let path = &self.cfg.projections[p.projection_start as usize..(p.projection_start + p.projection_len) as usize];
        for step in path {
            match *self.expr(ExprId(step.origin_expr)) {
                Expr::Field { base, .. } if matches!(self.c.types.get(self.c.ty_of(base)), Ty::Struct(_)) => {}
                Expr::Index { base, .. } if matches!(self.c.types.get(self.c.ty_of(base)), Ty::Array { .. }) => {}
                _ => return value,
            }
        }
        let Some(&(_, root)) = self.temp_drops.iter().rev().find(|(expr, _)| expr.0 == p.root) else { return value };
        self.cfg.add_place(ScfgPlace { root: self.cfg.places[root as usize].root, ..p })
    }
    fn bind_temp(&mut self, id: ExprId, value: u32) -> u32 {
        let place = self.place(id);
        if self.cfg.places.get(place as usize).is_some_and(|p| p.root_kind == SC_ROOT_TEMP)
            && value != SC_NO { self.projected_owner(id, place, value) } else { place }
    }
    fn address_place(&mut self, id: ExprId, fallback: u32, depth: u8) -> u32 {
        if depth >= 64 { self.cfg.failed = true; return fallback; }
        let place = self.place(id);
        if self.cfg.places.get(place as usize).is_some_and(|p| p.root_kind != SC_ROOT_TEMP) { return place; }
        match self.expr(id) {
            Expr::Field { base, .. } => {
                let p = self.address_place(*base, fallback, depth + 1);
                let field = match self.c.expr_res.get(&id) { Some(ExprRes::FieldAccess(_, i)) => *i as u32, _ => 0 };
                self.project(p, SC_PROJ_FIELD, field, id)
            }
            Expr::Index { base, idx, .. } => {
                let p = self.address_place(*base, fallback, depth + 1);
                self.project(p, SC_PROJ_INDEX, idx.0, id)
            }
            Expr::Deref(base) => {
                let p = self.address_place(*base, fallback, depth + 1);
                self.project(p, SC_PROJ_DEREF, 0, id)
            }
            _ => self.cfg.ops.iter().rev().find(|o| o.origin_expr == id.0 && o.dst != SC_NO
                && matches!(o.kind, SC_ASSIGN | SC_MOVE | SC_COPY | SC_BORROW | SC_CALL | SC_UNINIT)).map_or(fallback, |o| o.dst),
        }
    }
    fn source_place(&mut self, id: ExprId, value: u32) -> u32 {
        // A rejected projection never transferred its owner. Keep the value
        // for subsequent operations without moving the original place.
        if self.cfg.ops.last().is_some_and(|o| o.kind == SC_COPY && o.origin_expr == id.0
            && o.dst == value && matches!(o.flags, SC_TAKE_PLACE | SC_TAKE_FIELD | SC_TAKE_GLOBAL | SC_TAKE_CAPTURE
                | SC_CONST_PAYLOAD | SC_ENUM_PAYLOAD)) { return value; }
        match self.expr(id) {
            Expr::Ident(_) | Expr::Field { .. } | Expr::Deref(_) | Expr::Index { .. } => self.bind_temp(id, value),
            _ => value,
        }
    }
    fn view_target(&self, source: ExprId, target: TyId) -> bool {
        let from = self.c.ty_of(source);
        let types = &self.c.types;
        if target == types.error { return false; }
        let to = types.unwrap_opts(target);
        let owner = match types.get(to) {
            Ty::Str => Some(types.u8_),
            Ty::Slice { is_const: true, inner } => Some(*inner),
            _ => None,
        };
        owner.is_some_and(|elem| elem == types.u8_ && matches!(self.expr(source), Expr::FStr(_))
            || from != types.error && self.c.vec_buf_elem(from).is_some_and(|(_, _, e)| e == elem))
            || from != types.error && matches!(types.get(from), Ty::Array { .. }) && types.is_slice_like(to) && types.can_widen(from, target)
    }
    fn uninit(&self, ty: TyId) -> bool {
        matches!(*self.c.types.get(ty), Ty::Struct(s) if is_uninit_struct(&self.c.types, &self.c.program.modules, s))
    }
    fn add_temp_drop(&mut self, id: ExprId, dst: u32) {
        if dst != SC_NO && self.facts.owns(self.c.ty_of(id)) { self.temp_drops.push((id, dst)); }
    }
    fn consume_temp(&mut self, val: u32) {
        if let Some(i) = self.temp_drops.iter().rposition(|&(_, p)| p == val) { self.temp_drops.swap_remove(i); }
    }
    fn flush(&mut self, span: Span, keep: u32) {
        self.pending_drops(span, keep);
        self.temp_drops.truncate(self.temp_base);
    }
    fn pending_drops(&mut self, span: Span, keep: u32) {
        for i in (self.temp_base..self.temp_drops.len()).rev() {
            let (expr, p) = self.temp_drops[i];
            if p != keep { self.point(None, span, op(SC_DROP).sub(2).data(SC_NO, SC_NO, p).aux(expr.0).targets(self.c.ty_of(expr).0, 0)); }
        }
    }
}

fn is_send_call(name: &str) -> bool {
    matches!(name, "go" | "go_void" | "send" | "spawn" | "pool_spawn" | "pool_submit" | "for_each"
        | "map" | "reduce" | "join" | "join2" | "shared" | "shared_lock" | "locked" | "oneshot" | "with" | "with_mut" | "chan")
}

impl Walker<'_> {
    fn argument(&mut self, id: ExprId, pi: usize, ty: Option<TyId>) -> u32 {
        let val = self.input(id, ty.is_some_and(|t| self.facts.moves(t)));
        let Some(t) = ty else { return val };
        if self.view_target(id, t) {
            let dst = self.temp();
            let p = self.bind_temp(id, val);
            self.expr_op(id, op(SC_BORROW).data(dst, val, p).aux(pi as u32).flag(true));
            return dst;
        }
        if self.facts.moves(t) {
            let p = self.source_place(id, val);
            if self.cfg.places.get(p as usize).is_some_and(|p| p.root_kind != SC_ROOT_TEMP) {
                let dst = self.temp();
                self.expr_op(id, op(SC_MOVE).data(dst, p, SC_NO).aux(pi as u32));
                return dst;
            }
            self.consume_temp(val);
        }
        val
    }

    fn arguments(&mut self, id: ExprId) -> (u32, u32) {
        let args = args::actual_args(self.c, id.0);
        let n = args.len();
        let start = self.cfg.values.len();
        self.cfg.values.resize(start + n, SC_NO);
        for (i, arg) in args.enumerate() {
            let ty = args::parameter_ty(self.c, id.0, arg.param);
            self.cfg.values[start + i] = self.argument(arg.expr, arg.param.unwrap_or(i), ty);
        }
        (start as u32, n as u32)
    }

    fn receiver(&mut self, base: ExprId) -> u32 {
        match self.c.expr_res.get(&base) {
            None | Some(ExprRes::None | ExprRes::Fn(_) | ExprRes::MethodCall { .. } | ExprRes::Builtin(_)
                | ExprRes::ExternFn(_) | ExprRes::EnumVal(..) | ExprRes::Const(_) | ExprRes::FloatConst(_)
                | ExprRes::ConstStr(_) | ExprRes::ConstArray(_)) => SC_NO,
            _ => self.place(base),
        }
    }

    fn call(&mut self, id: ExprId, callee: ExprId, args: &[CallArg]) -> u32 {
        let (name, recv) = match self.expr(callee) {
            Expr::Ident(n) => (n.as_str(), None),
            Expr::Field { base, name } => (name.as_str(), Some(*base)),
            _ => ("", None),
        };
        let mut place = recv.map_or(SC_NO, |r| self.receiver(r));
        if recv.is_none() && let Some(ExprRes::Fn(f)) = self.c.expr_res.get(&callee)
            && self.c.fns.get(f.0 as usize).is_some_and(|f| f.recv.is_some() || f.recv_enum.is_some())
        { place = self.root(SC_ROOT_PARAM, 0); }
        let cal = self.expr_value(callee);
        let (start, n) = self.arguments(id);
        let dst = self.temp();
        if self.cfg.places.get(place as usize).is_some_and(|p| p.root_kind == SC_ROOT_TEMP)
            || (place == SC_NO && recv.is_some() && matches!(summary::resolved_call(self.c, id.0),
                Some(ExprRes::MethodCall { .. } | ExprRes::IfaceCall { .. }))) {
            place = recv.map_or(cal, |base| self.projected_owner(base, place, cal));
        }
        let mut call = match name {
            _ if summary::closes_value(self.c, id.0) => {
                let p = if let Some(base) = recv {
                    self.bind_temp(base, cal)
                } else if place != SC_NO { place
                } else if let Some(a) = args::actual_args(self.c, id.0).next() {
                    match self.expr(a.expr) {
                        Expr::AddrOf(x) => self.bind_temp(*x, self.cfg.values[start as usize]),
                        _ => self.source_place(a.expr, self.cfg.values[start as usize]),
                    }
                } else { cal };
                op(SC_CLOSE).data(dst, p, p).aux(SC_NO)
            }
            "write" | "take" | "take_live" | "drop_in_place" | "drop_live"
                if recv.is_some_and(|r| self.uninit(self.c.ty_of(r))) => {
                let sub = if name == "write" { SC_UNINIT_WRITE } else { SC_UNINIT_TAKE };
                let p = self.place(recv.unwrap());
                op(SC_UNINIT).sub(sub).data(dst, cal, p).aux(start).targets(n, 0)
            }
            _ => {
                if is_send_call(name) { self.expr_op(id, op(SC_CHECK_SEND).sub(1).aux(id.0)); }
                op(SC_CALL).data(dst, cal, place).aux(start).targets(n, 0)
            }
        };
        if call.kind == SC_CLOSE { call.flags = self.borrowed_payload(call.place); }
        self.expr_op(id, call);
        let ty = self.c.ty_of(id);
        if self.facts.send(ty) {
            self.expr_op(id, op(SC_CHECK_SEND).sub(2).data(SC_NO, dst, SC_NO).aux(ty.0));
        }
        let diverges = match summary::resolved_call(self.c, id.0) {
            Some(ExprRes::Builtin(super::Builtin::Trap | super::Builtin::ComptimeError | super::Builtin::Rt(crate::mir::RuntimeFn::Exit))) => true,
            Some(ExprRes::Builtin(super::Builtin::Assert)) => args.len() == 1
                && args[0].name.is_none() && matches!(self.expr(args[0].value), Expr::Bool(false)),
            _ => false,
        };
        if diverges {
            self.expr_op(id, op(SC_EXIT).sub(SC_RETURN).flag(true));
        } else { self.add_temp_drop(id, dst); }
        dst
    }

    fn init_value(&mut self, id: ExprId, parent: u32, index: usize, value: ExprId, ty: Option<TyId>) {
        let dst = self.project(parent, SC_PROJ_FIELD, index as u32, id);
        let val = self.input(value, ty.is_some_and(|t| self.facts.moves(t)));
        let src = self.source_place(value, val);
        if ty.is_some_and(|t| self.view_target(value, t)) {
            let p = self.bind_temp(value, val);
            let d = self.next_generation(dst, p, false);
            self.expr_op(value, op(SC_BORROW).data(d, val, p).flag(true));
        } else {
            let moved = ty.is_some_and(|t| self.facts.moves(t));
            if moved && self.cfg.places.get(src as usize).is_none_or(|p| p.root_kind == SC_ROOT_TEMP) {
                self.consume_temp(val);
            }
            let source = if moved { src } else { val };
            let d = self.next_generation(dst, source, moved);
            self.expr_op(value, op(if moved { SC_MOVE } else { SC_COPY }).data(d, source, SC_NO));
        }
    }
}

pub(super) fn lower_fn(c: &Checked, sm: &SourceMap, facts: &Facts, sig: &FnSig, body: &[StmtId]) -> Scfg {
    let mut w = Walker::new(c, sm, facts, Some(sig), sig.span, sig.ret, Scfg::new(sig.id.0));
    if let Some(&ty) = c.drops.helpers.get(&sig.id) { w.cleanup_body(ty); }
    else { w.body(body); }
    w.cfg
}
