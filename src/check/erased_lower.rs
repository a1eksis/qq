//! Build fully typed, private adapters before computing safety summaries.
//! Keeping dispatch visible as an ordinary indirect call preserves transitive
//! global writes from the target and the concrete environment's destructor.
use super::collect::Checker;
use super::erased::Helper;
use super::fx::NO_TY;
use super::*;

impl Checker<'_> {
    pub(super) fn materialize_erased(&mut self, arena: &mut Arena) {
        self.prepare_erased();
        for (fid, helper) in std::mem::take(&mut self.erased.bodies) {
            let span = self.fns[fid.0 as usize].span;
            let mut b = Body { ck: self, arena, fid, span };
            match helper {
                Helper::Dispatch(sid, slot) => b.dispatch(sid, slot),
                Helper::Invoke(target) => b.invoke(target),
                Helper::Destroy(ty, close) => b.destroy(ty, close),
                Helper::Pack(invoke, destroy) => b.pack(invoke, destroy),
                Helper::FnThunk(target) => b.fn_thunk(target),
            }
        }
        for (id, thunk) in std::mem::take(&mut self.erased.fn_sites) {
            arena.exprs[id.0 as usize].0 = Expr::Lambda { params: Vec::new(), body: Vec::new(), move_captures: false };
            self.expr_res.insert(id, ExprRes::Closure { thunk, captures: Vec::new() });
        }
        for (id, concrete, pack) in std::mem::take(&mut self.erased.conversions) {
            // Leave source ownership checks on the original, concrete argument.
            let span = arena.get_expr(id).1;
            let name = self.fns[pack.0 as usize].name.clone();
            let callee = arena.expr(Expr::Ident(name), span);
            self.expr_ty.push(NO_TY);
            self.expr_has_err.push(false);
            self.expr_res.insert(callee, ExprRes::Fn(pack));
            let child = ExprId(arena.exprs.len() as u32);
            let call = Expr::Call { callee, type_args: vec![], args: vec![CallArg { name: None, value: child }] };
            let old = std::mem::replace(&mut arena.exprs[id.0 as usize].0, call);
            arena.expr(old, span);
            self.expr_ty[id.0 as usize] = self.fns[pack.0 as usize].ret;
            self.expr_ty.push(concrete);
            self.expr_has_err.push(false);
            if let Some(res) = self.expr_res.insert(id, ExprRes::Fn(pack)) { self.expr_res.insert(child, res); }
            if let Some(order) = self.call_arg_order.remove(&id) { self.call_arg_order.insert(child, order); }
        }
    }
}

struct Body<'a, 'b> {
    ck: &'a mut Checker<'b>,
    arena: &'a mut Arena,
    fid: FnId,
    span: Span,
}

impl Body<'_, '_> {
    fn expr(&mut self, e: Expr, ty: TyId, res: Option<ExprRes>) -> ExprId {
        let id = self.arena.expr(e, self.span);
        self.ck.expr_ty.push(ty);
        self.ck.expr_has_err.push(false);
        if let Some(r) = res { self.ck.expr_res.insert(id, r); }
        id
    }

    fn stmt(&mut self, stmt: Stmt) -> StmtId {
        let id = self.arena.stmt(stmt, self.span);
        self.ck.fn_bodies[self.fid.0 as usize].4.push(id);
        id
    }

    fn local(&mut self, name: String, ty: TyId) -> ExprId {
        self.expr(Expr::Ident(name.clone()), ty, Some(ExprRes::Local(name)))
    }

    fn param(&mut self, i: usize) -> ExprId {
        let (name, ty, _) = self.ck.fns[self.fid.0 as usize].params[i].clone();
        self.local(name, ty)
    }

    fn field(&mut self, sid: StructId, slot: usize) -> ExprId {
        let f = &self.ck.types.structs[sid.0 as usize].fields[slot];
        self.expr(Expr::Ident(f.name.clone()), f.ty, Some(ExprRes::SelfField(sid, slot)))
    }

    fn cast(&mut self, inner: ExprId, ty: TyId) -> ExprId {
        let target = TypeExpr::Named(format!("__rf${}", ty.0));
        self.expr(Expr::Cast { inner, ty: target }, ty, None)
    }

    fn call(&mut self, callee: ExprId, values: Vec<ExprId>, ty: TyId, res: Option<ExprRes>) -> ExprId {
        let args = values.into_iter().map(|value| CallArg { name: None, value }).collect();
        self.expr(Expr::Call { callee, type_args: vec![], args }, ty, res)
    }

    fn builtin(&mut self, op: Builtin, args: Vec<ExprId>, result: TyId) -> ExprId {
        let callee = self.expr(Expr::Ident("__builtin$".into()), NO_TY, Some(ExprRes::Builtin(op)));
        self.call(callee, args, result, Some(ExprRes::Builtin(op)))
    }

    fn exec(&mut self, op: Builtin, args: Vec<ExprId>) {
        let call = self.builtin(op, args, self.ck.types.void);
        self.stmt(Stmt::Expr(call));
    }

    fn dispatch(&mut self, sid: StructId, slot: usize) {
        let callee = self.field(sid, slot);
        let env = self.field(sid, 0);
        let ptr_ty = self.ck.expr_ty[callee.0 as usize];
        let Ty::FnPtr { params, ret } = self.ck.types.get(ptr_ty) else { unreachable!() };
        let (marker, n, ret) = (params[0], params.len() - 1, *ret);
        let mut args = vec![self.cast(env, marker)];
        args.extend((0..n).map(|i| self.param(i)));
        let call = self.call(callee, args, ret, None);
        self.stmt(Stmt::Expr(call));
    }

    fn invoke(&mut self, target: FnId) {
        let f = &self.ck.fns[target.0 as usize];
        let (sid, name, ret, n) = (f.recv.unwrap(), f.name.clone(), f.ret, f.params.len());
        let concrete = self.ck.types.intern(Ty::Struct(sid));
        let ptr = self.ck.types.ptr(false, concrete);
        let env = self.param(0);
        let recv = self.cast(env, ptr);
        let method = ExprRes::MethodCall { recv, func: target };
        let callee = self.expr(Expr::Field { base: recv, name }, NO_TY, Some(method.clone()));
        let args = (1..=n).map(|i| self.param(i)).collect();
        let call = self.call(callee, args, ret, Some(method));
        self.stmt(Stmt::Expr(call));
    }

    fn fn_thunk(&mut self, target: FnId) {
        let f = &self.ck.fns[target.0 as usize];
        let (name, ret, n) = (f.name.clone(), f.ret, f.params.len());
        let callee = self.expr(Expr::Ident(name), NO_TY, Some(ExprRes::Fn(target)));
        let args = (1..=n).map(|i| self.param(i)).collect();
        let call = self.call(callee, args, ret, Some(ExprRes::Fn(target)));
        self.stmt(Stmt::Expr(call));
    }

    fn destroy(&mut self, ty: TyId, close: Option<FnId>) {
        if close.is_some() {
            let ptr = self.ck.types.ptr(false, ty);
            let env = self.param(0);
            let value = self.cast(env, ptr);
            self.exec(Builtin::DropVal(close), vec![value]);
        }
        let env = self.param(0);
        self.exec(Builtin::Rt(RuntimeFn::Free), vec![env]);
    }

    fn pack(&mut self, invoke: FnId, destroy: FnId) {
        let f = &self.ck.fns[self.fid.0 as usize];
        let (ty, wrapper) = (f.params[0].1, f.ret);
        let Ty::Struct(sid) = *self.ck.types.get(wrapper) else { unreachable!() };
        let record = &self.ck.types.structs[sid.0 as usize];
        let [env, call, drop] = std::array::from_fn(|i| record.fields[i].ty);
        // An empty closure still needs a unique allocation with a valid address.
        let size = self.ck.types.layout(ty).size.max(1);
        let bytes = self.expr(Expr::Int(size), self.ck.types.u64_, None);
        let value = self.builtin(Builtin::Rt(RuntimeFn::Alloc), vec![bytes], env);
        let local = self.stmt(Stmt::DeclVar { name: "env".into(), ty: Some(TypeExpr::Named(format!("__rf${}", env.0))), value: Some(value) });
        self.ck.stmt_var_ty.insert(local, env);
        let ptr = self.local("env".into(), env);
        self.exec(Builtin::Assert, vec![ptr]);
        let ptr = self.local("env".into(), env);
        let inner = self.ck.types.ptr(false, ty);
        let dst = self.cast(ptr, inner);
        let source = self.param(0);
        self.exec(Builtin::Store, vec![dst, source]);
        let values = [
            self.local("env".into(), env),
            self.expr(Expr::Ident("__call$".into()), call, Some(ExprRes::FnVal(invoke))),
            self.expr(Expr::Ident("__free$".into()), drop, Some(ExprRes::FnVal(destroy))),
        ];
        let fields = values.into_iter().map(|value| LitField { name: None, name_start: 0, value }).collect();
        let result = self.expr(Expr::StructLit { ty: None, fields }, wrapper, None);
        self.stmt(Stmt::Expr(result));
    }
}
