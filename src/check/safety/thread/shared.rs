use super::*;

impl Checker<'_> {
    pub(in crate::check) fn check_chan_send(&mut self, ty: TyId, span: Span, sc: &mut SCtx) {
        self.check_call_send(ty, span, sc, None);
    }

    pub(in crate::check) fn check_call_send(&mut self, ty: TyId, span: Span, sc: &mut SCtx, callee: Option<ExprId>) {
        if sc.in_trust || sc.fn_has_mem || sc.skip_send { return; }
        if let Some(mut msg) = self.thread_error(ty, 0, &mut Vec::new())
            && sc.seen_e134.insert((span.file.0, span.start))
        {
            if callee.is_some_and(|f| self.can_lock_shared_payload(f)) {
                msg.push_str(" (use par.shared_lock and read via .with)");
            }
            self.diags.error("E134", span, msg);
        }
    }

    fn can_lock_shared_payload(&self, id: ExprId) -> bool {
        let Some(&ExprRes::Fn(fid)) = self.expr_res.get(&id) else { return false };
        let sig = &self.fns[fid.0 as usize];
        let modules = self.mod_meta();
        if !is_par_mod(modules, sig.module) || sig.name.split('$').next() != Some("shared") { return false; }
        self.fn_type_subst.get(&fid).and_then(|s| s.get("T")).is_some_and(|&ty|
            is_send_ty(&self.types, modules, ty, &mut Vec::new())
                && self.thread_error(ty, 2, &mut Vec::new()).is_none())
    }
}
