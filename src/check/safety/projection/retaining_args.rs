use super::*;

#[derive(Default)]
pub(in super::super::super) struct RetainingCall {
    call: Option<Span>,
    current: Option<ExprId>,
    source: Option<ExprId>,
    ambiguous: bool,
}

impl RetainingCall {
    pub(in super::super::super) fn new(span: Span) -> Self {
        Self { call: Some(span), ..Self::default() }
    }

    // A second source can reach the same error even when the call site is deduplicated.
    pub(in super::super::super) fn record(&mut self, span: Span) {
        if !self.call.is_some_and(|call| call.file == span.file && call.start == span.start) { return; }
        if self.current.is_none() || self.source.is_some_and(|src| Some(src) != self.current) {
            self.ambiguous = true;
        } else {
            self.source = self.current;
        }
    }
}

impl Checker<'_> {
    pub(in super::super::super) fn emit_e122(&mut self, sc: &mut SCtx, span: Span, msg: String) {
        self.emit_e122_origin(sc, span, msg, None);
    }

    pub(in super::super::super) fn emit_e122_origin(&mut self, sc: &mut SCtx, span: Span, msg: String, origin: Option<crate::span::EffectOrigin>) {
        sc.retaining_call.record(span);
        if !sc.seen_e122.insert((span.file.0, span.start)) { return; }
        self.diags.error("E122", span, msg);
        self.diags.items.last_mut().unwrap().origin = origin;
    }

    #[allow(clippy::too_many_arguments)]
    pub(in super::super::super) fn taint_retaining_arg(&mut self, arena: &Arena, dst: ExprId, src: ExprId, span: Span, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State) {
        sc.retaining_call.current = Some(src);
        self.taint_escape_arg(arena, dst, span, sum, sc, st);
        sc.retaining_call.current = None;
    }

    // Loop and defer analysis can revisit a call with different argument origins.
    fn other_retaining_source(&self, arena: &Arena, id: ExprId, func: FnId, src: ExprId, sum: &SafetySummaries) -> bool {
        let Expr::Call { args, .. } = arena.get_expr(id).0 else { return true };
        let recv = match self.expr_res.get(&id) {
            Some(ExprRes::MethodCall { recv, .. }) => Some((0, *recv)),
            _ => None,
        };
        let ord = self.call_arg_order.get(&id);
        let slots = recv.into_iter().chain(args.iter().enumerate().map(|(i, a)|
            (ord.and_then(|o| o.get(i)).copied().unwrap_or(i) + 1, a.value)));
        slots.clone().any(|(slot, actual)| actual != src && (
            sum.stores_to_global(func, slot)
            || sum.self_stores.fn_slot.contains_key(&(func, slot))
            || slots.clone().any(|(dst, _)| dst != slot && sum.stores_into(func, dst, slot))
        ))
    }

    pub(in super::super::super) fn finish_retaining_call(
        &mut self, arena: &Arena, (id, func, first): (ExprId, FnId, usize),
        sum: &SafetySummaries, sc: &mut SCtx, prev: RetainingCall,
    ) {
        let note = std::mem::replace(&mut sc.retaining_call, prev);
        let (Some(call), Some(src), false) = (note.call, note.source, note.ambiguous) else { return };
        if (sc.auto.cloop != 0 || sc.defer_base != 0) && self.other_retaining_source(arena, id, func, src, sum) { return; }
        if let Some(d) = self.diags.items[first..].iter_mut().find(|d| d.code == "E122" && d.span == call && d.origin.is_none()) {
            d.origin = Some(crate::span::EffectOrigin {
                span: arena.get_expr(src).1,
                reason: "reference to local data comes from here".into(),
                chain: Vec::new(),
            });
        }
    }
}
