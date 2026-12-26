//! Adapter from interprocedural summaries to standalone validation facts.
use super::{collect::Checker, safety_sum::SafetySummaries, scfg::{Facts, summary::Summary}, validate_const::{ConstFacts, ConstFnFacts}, *};

pub(super) struct ValidationFacts {
    pub constants: ConstFacts,
    pub move_types: Vec<bool>,
}

impl ValidationFacts {
    pub fn is_move(&self, ty: TyId) -> bool { self.move_types.get(ty.0 as usize).copied().unwrap_or(false) }
}

pub(super) fn from_legacy(checker: &Checker<'_>, sum: &SafetySummaries) -> ValidationFacts {
    let fns = (0..checker.fns.len()).map(|i| ConstFnFacts {
        returns: sum.fn_ret_borrows[i] | sum.fn_ret_arena[i],
        writes: sum.fn_mutates_param[i] | sum.fn_closes_arg[i] | sum.fn_stores_global[i],
        exports: sum.fn_stores_arg[i].iter().fold(0, |mask, row| mask | row),
        receiver_export: sum.fn_stores_arg[i].iter().skip(1).any(|row| row & 1 != 0),
    }).collect();
    let move_types = (0..checker.types.tys.len()).map(|i| sum.is_move_ty(&checker.types, TyId(i as u32))).collect();
    ValidationFacts { constants: ConstFacts { fns }, move_types }
}

pub(super) fn from_scfg(tys_len: usize, facts: &Facts, sum: &Summary) -> ValidationFacts {
    let mut fns: Vec<ConstFnFacts> = sum.fns.iter().map(|s| ConstFnFacts {
        returns: s.ret_b | s.ret_a,
        writes: s.mut_p | s.scalar_mut | s.close_p | s.reset_p | s.glob_p,
        exports: 0,
        receiver_export: false,
    }).collect();
    for edge in &sum.stores {
        if let Some(f) = fns.get_mut(edge.fid as usize) {
            if edge.src_slot < 64 { f.exports |= 1u64 << edge.src_slot; }
            if edge.dst_slot > 0 && edge.src_slot == 0 { f.receiver_export = true; }
        }
    }
    let move_types = (0..tys_len).map(|i| facts.moves(TyId(i as u32))).collect();
    ValidationFacts { constants: ConstFacts { fns }, move_types }
}

enum CutoverInputs {
    Resolve(Vec<scfg::drop_effects::Cleanup>),
    Ready(ValidationFacts),
}

impl Checker<'_> {
    fn cutover_inputs(&mut self, arena: &mut Arena, modules: &[Module], start: usize) -> CutoverInputs {
        let mut checked = Checked {
            library_mode: self.library_mode,
            types: std::mem::take(&mut self.types),
            fns: std::mem::take(&mut self.fns),
            fn_bodies: std::mem::take(&mut self.fn_bodies),
            globals: std::mem::take(&mut self.globals),
            globals_size: self.globals_size,
            externs: std::mem::take(&mut self.externs),
            consts: HashMap::new(),
            const_strs: Vec::new(),
            const_arrays: Vec::new(),
            err_aliases: HashMap::new(),
            mod_names: HashMap::new(),
            exports: Default::default(), mod_aliases: HashMap::new(),
            expr_ty: super::fx::ty_vec_to_std(self.expr_ty.clone(), ExprId),
            expr_err: HashMap::new(),
            expr_res: std::mem::take(&mut self.expr_res).into_iter().collect(),
            call_arg_order: std::mem::take(&mut self.call_arg_order),
            drops: std::mem::take(&mut self.drops),
            fn_values: std::mem::take(&mut self.fn_values),
            thread_substs: super::fx::FxMap::default(),
            stmt_var_ty: std::mem::take(&mut self.stmt_var_ty),
            stmt_close: std::mem::take(&mut self.stmt_close),
            stmt_with_key: std::mem::take(&mut self.stmt_with_key),
            vtables: std::mem::take(&mut self.vtables),
            expr_iface_box: std::mem::take(&mut self.expr_iface_box),
            docs: HashMap::new(),
            erased_bounds: Vec::new(),
            erased_generated: std::mem::take(&mut self.erased.generated),
            legacy_safety_runs: self.legacy_safety_runs,
            program: Program { arena: std::mem::take(arena), modules: modules.to_vec() },
        };
        let mut scfg_facts = Facts::new(&checked);
        scfg_facts.const_validation = true;
        let owners = if start >= checked.fn_bodies.len() || self.diags.has_errors() { Vec::new() } else {
            scfg::drop_effects::collect(&checked, self.sm, &scfg_facts, start, &self.expr_has_err, &self.expr_err)
        };
        // Only the final specialization wave needs whole-program summaries.
        let inputs = if owners.is_empty() {
            checked.expr_err = self.expr_err.iter().map(|(&id, tags)| (id, tags.clone())).collect();
            let sums = scfg::summary::build_summaries(&checked, self.sm, &scfg_facts);
            CutoverInputs::Ready(from_scfg(checked.types.tys.len(), &scfg_facts, &sums))
        } else { CutoverInputs::Resolve(owners) };
        self.types = checked.types;
        self.fns = checked.fns;
        self.fn_bodies = checked.fn_bodies;
        self.globals = checked.globals;
        self.externs = checked.externs;
        self.expr_res = checked.expr_res.into_iter().collect();
        self.call_arg_order = checked.call_arg_order;
        self.drops = checked.drops;
        self.fn_values = checked.fn_values;
        self.stmt_var_ty = checked.stmt_var_ty;
        self.stmt_close = checked.stmt_close;
        self.stmt_with_key = checked.stmt_with_key;
        self.vtables = checked.vtables;
        self.expr_iface_box = checked.expr_iface_box;
        self.erased.generated = checked.erased_generated;
        *arena = std::mem::take(&mut checked.program.arena);
        inputs
    }

    pub(super) fn validate_cutover(&mut self, arena: &mut Arena, modules: &[Module], ctx: &mut fx::FnCtx) {
        let mut start = 0;
        let vfacts = loop {
            let end = self.fn_bodies.len();
            let owners = match self.cutover_inputs(arena, modules, start) {
                CutoverInputs::Ready(facts) => break facts,
                CutoverInputs::Resolve(owners) => owners,
            };
            for (mut owner, param) in owners {
                owner.method = self.lookup_close_fn(arena, owner.ty, owner.span, true);
                let plan = &mut self.drops.implicit;
                if let Some(i) = param { plan.by_site.insert(implicit::Binding::Param(owner.caller, i), plan.owners.len()); }
                plan.owners.push(owner);
            }
            if self.fn_bodies.len() > end {
                if !self.infer_close_suffix(arena, ctx, end) { return; }
                self.materialize_owned(arena);
            }
            start = end;
        };
        self.link_implicit_drops(arena, ctx);
        self.validate_globals(arena, &vfacts);
        for bi in 0..self.fn_bodies.len() {
            let fid = self.fn_bodies[bi].0;
            if self.erased.generated.contains(&fid) || self.drops.helpers.contains_key(&fid) { continue; }
            let body = std::mem::take(&mut self.fn_bodies[bi].4);
            let locals = self.validate_body(arena, fid, &body, &vfacts);
            self.validate_frame(fid, locals);
            self.fn_bodies[bi].4 = body;
        }
    }
}
