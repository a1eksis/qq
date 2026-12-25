//! Global initializer bodies share typed lowering without semantic function entries.
use super::*;

impl<'a> Walker<'a> {
    pub(super) fn new(c: &'a Checked, sm: &'a SourceMap, facts: &'a Facts, sig: Option<&'a FnSig>,
            source_span: Span, ret: TyId, cfg: Scfg) -> Self {
        Self {
            c, sm, facts, sig, source_span, ret, cfg, block: 0, depth: 0,
            next_temp: c.program.arena.exprs.len() as u32,
            borrowed_payloads: Vec::new(), defers: Vec::new(), loops: Vec::new(), locals: Vec::new(), bindings: Vec::new(),
            generations: vec![0; sig.map_or(0, |f| f.params.len())], temp_drops: Vec::new(), temp_base: 0,
        }
    }

    pub(super) fn params(&self) -> &'a [(String, TyId, bool)] {
        self.sig.map_or(&[], |f| f.params.as_slice())
    }
}

pub(super) fn lower_global(c: &Checked, sm: &SourceMap, facts: &Facts, gi: usize) -> Scfg {
    let g = &c.globals[gi];
    let mut cfg = Scfg::new(SC_NO);
    cfg.is_global = true;
    cfg.global_id = g.id.0;
    let mut w = Walker::new(c, sm, facts, None, g.span, g.ty, cfg);
    if facts.send(g.ty) { w.point(None, g.span, op(SC_CHECK_SEND).sub(2).aux(g.ty.0)); }
    if let Some(id) = g.init {
        let mut value = w.expr_value(id);
        if !w.closed() {
            let moved = facts.moves(g.ty);
            let coerced = w.view_target(id, g.ty);
            if coerced {
                let dst = w.temp();
                let source = w.bind_temp(id, value);
                w.expr_op(id, op(SC_BORROW).data(dst, value, source).flag(true));
                value = dst;
            }
            let source = if moved { w.source_place(id, value) } else { value };
            let dst = w.root(SC_ROOT_GLOBAL, g.id.0);
            let store = op(if moved { SC_MOVE } else { SC_ASSIGN }).data(dst, source, dst);
            // The generated transfer consumes the coerced view, whose source can be a plain array.
            if coerced { w.record(None, w.span(id), store); }
            else { w.expr_op(id, store); }
            if moved { w.consume_temp(value); }
            w.flush(g.span, SC_NO);
            w.cleanup(Mark::default(), None, g.span, if moved { source } else { SC_NO }, false);
        }
    }
    if !w.closed() { w.point(None, g.span, op(SC_EXIT).sub(SC_RETURN).aux(SC_NO)); }
    w.cfg
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::{Arena, Program};
    use crate::span::DiagBag;

    #[test]
    fn initializer_context_preserves_owners_and_rejects_local_views() {
        for (source, expected) in [
            ("struct R: x uint\nR.close(): _=x\nmut G=if true {r=R{1}; r} else {R{2}}\n", None),
            ("mut G ?*uint=if true {x=1; &x} else {none}\n", Some("E122")),
            ("struct R: x uint\nR.close(): _=x\nmut G=if true {r=R{1}; r.close(); r.x} else {0}\n", Some("E123")),
            ("A uint[2]=[1,2]\nmut G const []uint=A\n", None),
            ("mut G const []uint=[1,2]\n", Some("E122")),
            ("mut G=missing\n", None),
            ("mut G=missing(||1)\n", None),
        ] {
            let mut sm = SourceMap::new();
            let file = sm.add("globals.qq", None, source.into());
            let mut diags = DiagBag::default();
            let mut arena = Arena::default();
            let tokens = crate::lexer::lex(file, source, &mut diags);
            let module = crate::parser::parse_module("globals".into(), file, &tokens, &mut arena, &mut diags);
            let c = crate::check::check(Program { arena, modules: vec![module] }, &sm, &mut diags);
            let facts = Facts::new(&c);
            let cfg = lower_global(&c, &sm, &facts, 0);
            assert!(!cfg.failed);
            assert!(cfg.function(&c).is_none());
            assert_eq!(cfg.global_id, 0);
            assert!(cfg.places.iter().all(|p| p.root_kind != SC_ROOT_PARAM));
            let sums = summary::build_summaries(&c, &sm, &facts);
            let solved = solve::solve_cfg(&c, &cfg, &sums, &facts);
            let codes: Vec<_> = solved.diags.iter().map(|d| solve::diag_code(d.kind)).collect();
            assert_eq!(codes, expected.into_iter().collect::<Vec<_>>(), "{source}");
        }
    }
}
