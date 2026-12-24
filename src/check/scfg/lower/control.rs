//! Match and catch branch lowering with lexical payload bindings.
use super::*;
use crate::ast::Pattern;

impl<'a> Walker<'a> {
    pub(in crate::check::scfg) fn receiver_binding(&self) -> bool {
        !self.bindings.iter().any(|(name, _)| *name == "self")
            && (self.sig.recv.is_some() || self.sig.recv_enum.is_some()
                || self.facts.receiver_closures.contains(&self.sig.id))
    }

    pub(super) fn lambda_captures(&mut self, id: ExprId, dst: u32) {
        let Some(ExprRes::Closure { captures, .. }) = self.c.expr_res.get(&id) else { return };
        for (name, outer_capture, is_self) in captures {
            if *is_self || outer_capture.is_some() { continue; }
            let place = self.local(name);
            self.expr_op(id, op(SC_BORROW).sub(3).data(dst, place, place).flag(true));
        }
    }

    pub(super) fn arms(&mut self, site: Result<ExprId, StmtId>, scrut: ExprId,
            mut arms: impl ExactSizeIterator<Item = (&'a [StmtId], Option<(&'a Pattern, Span)>)>, catch: bool) -> u32 {
        let val = self.expr_value(scrut);
        let join = self.cfg.new_block();
        let dst = if site.is_ok() { self.temp() } else { SC_NO };
        while let Some((body, pattern)) = arms.next() {
            let scope = self.bindings.len();
            let yes = self.cfg.new_block();
            let no = if !catch && arms.len() == 0 { join } else { self.cfg.new_block() };
            let branch = jump(yes, no).data(SC_NO, val, SC_NO).flag(catch);
            match site {
                Ok(e) => self.expr_op(e, branch),
                Err(s) => self.stmt_op(s, branch),
            }
            self.block = yes;
            if let Some((pat, span)) = pattern { self.bind_match_arm(pat, span, val); }
            match site {
                Ok(e) => { self.tail(body, dst, e); self.expr_goto(join, e); }
                Err(s) => {
                    self.stmts(body);
                    if !self.closed() { self.goto(join, None, self.stmt_ref(s).1); }
                }
            }
            self.bindings.truncate(scope);
            self.block = no;
        }
        // Only the success edge carries the fallible call's result. Each handled error has its own tail.
        if catch && let Ok(e) = site {
            self.expr_op(e, op(SC_COPY).data(dst, val, SC_NO));
            self.expr_goto(join, e);
        }
        self.block = join;
        dst
    }

    fn bind_match_arm(&mut self, pat: &'a Pattern, span: Span, value: u32) {
        let pat = match pat { Pattern::Or(ps) => ps.first().unwrap_or(pat), _ => pat };
        if let Pattern::Variant { binds, .. } = pat {
            for name in binds {
                if name == "_" { continue; }
                let place = self.bind(name);
                self.point(None, span, op(SC_COPY).data(place, value, place));
            }
        }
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
