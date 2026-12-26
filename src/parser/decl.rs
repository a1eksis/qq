use crate::ast::{
    Decl, EnumVariant, ErrSetExpr, ExprId, FieldDecl, FnDecl, IfaceMethod, Param,
    StmtId, TypeExpr,
};
use crate::lexer::TokKind;
use crate::span::Span;

use super::{BLOCK_OPTS, FrameOpts, ITEMS_OPTS, Parser, VAL_BLOCK_OPTS};

fn default_uint() -> TypeExpr {
    TypeExpr::Named("uint".into())
}

fn drain_typed<T>(
    pending: &mut Vec<(String, bool, Span)>,
    ty: TypeExpr,
    out: &mut Vec<T>,
    mut mk: impl FnMut(String, TypeExpr, bool, Span) -> T,
) {
    for (name, flag, span) in pending.drain(..) {
        out.push(mk(name, ty.clone(), flag, span));
    }
}

fn mk_field(name: String, ty: TypeExpr, is_pkg: bool, span: Span) -> FieldDecl {
    FieldDecl { name, ty, is_pkg, span }
}

fn mk_param(name: String, ty: TypeExpr, use_fields: bool, span: Span) -> Param {
    Param { name, ty, use_fields, default: None, span }
}

impl Parser<'_> {
    pub(super) fn parse_decl(&mut self, doc: String) -> Option<Decl> {
        let start = self.cur().span;
        self.eat(&TokKind::Pub);
        match &self.cur().kind {
            TokKind::Test => Some(self.parse_test(start)),
            TokKind::Enum => Some(self.parse_enum(start, doc)),
            TokKind::Iface => Some(self.parse_iface(start, doc)),
            TokKind::Type => Some(self.parse_err_alias(start, doc)),
            TokKind::Packed => {
                self.bump();
                self.eat(&TokKind::Struct);
                Some(self.parse_struct(start, true, doc))
            }
            TokKind::Struct => {
                self.bump();
                Some(self.parse_struct(start, false, doc))
            }
            TokKind::Const => {
                self.bump();
                Some(self.parse_const(start, doc))
            }
            TokKind::Mut => {
                self.bump();
                Some(self.parse_global(start, doc))
            }
            TokKind::Extern => {
                self.bump();
                Some(self.parse_extern(start, doc))
            }
            TokKind::Fn => {
                self.bump();
                let fallible = self.eat(&TokKind::Bang);
                Some(Decl::Fn(self.parse_fn(start, fallible, doc)))
            }
            TokKind::Bang => {
                self.bump();
                Some(Decl::Fn(self.parse_fn(start, true, doc)))
            }
            TokKind::Ident(_) => {
                if self.is_fn_decl() {
                    Some(Decl::Fn(self.parse_fn(start, false, doc)))
                } else {
                    match self.check_top_transfer_habit() {
                        1 => None,
                        2 => Some(Decl::Fn(self.parse_fn(start, false, doc))),
                        _ => Some(self.parse_const(start, doc)),
                    }
                }
            }
            _ => {
                self.unexpected_token("E012", "at top level");
                self.recover_decl();
                None
            }
        }
    }

    pub(super) fn is_fn_decl(&mut self) -> bool {
        let mark = self.save();
        self.bump();
        self.skip_type_param_list();
        let ok = if self.at(&TokKind::LParen) {
            true
        } else if self.eat(&TokKind::Dot) && self.at_member_ident() {
            self.bump();
            self.skip_type_param_list();
            self.at(&TokKind::LParen)
        } else {
            false
        };
        self.restore(mark);
        ok
    }

    fn skip_type_param_list(&mut self) {
        let mark = self.save();
        if !self.eat(&TokKind::Lt) {
            return;
        }
        let mut count = 0usize;
        while self.at_ident() {
            self.bump();
            count += 1;
            if !self.eat(&TokKind::Comma) {
                break;
            }
        }
        if count == 0 || !self.eat(&TokKind::Gt) {
            self.restore(mark);
        }
    }

    fn parse_type_params(&mut self) -> Vec<String> {
        if !self.eat(&TokKind::Lt) { return Vec::new(); }
        let out = self.parse_csv(&TokKind::Gt, |p| { let (tp, _) = p.expect_ident("type parameter"); (!tp.is_empty()).then_some(tp) });
        self.expect(&TokKind::Gt, "`>`");
        out
    }

    fn parse_test(&mut self, start: Span) -> Decl {
        self.bump();
        let name = if let TokKind::Str(b) = &self.cur().kind {
            let s = String::from_utf8_lossy(b).into_owned();
            self.bump();
            s
        } else {
            self.diags.error("E013", self.cur().span, "expected test name string");
            "unnamed".into()
        };
        let body = self.parse_block();
        Decl::Test { name, body, span: self.span_from(start) }
    }

    fn parse_enum(&mut self, start: Span, doc: String) -> Decl {
        self.bump();
        let (name, _) = self.expect_ident("enum name");
        let type_params = self.parse_type_params();
        let variants = self.parse_framed(ITEMS_OPTS, Self::parse_enum_variant);
        Decl::Enum { is_pkg: false, non_exhaustive: false, name, type_params, variants, doc, span: self.span_from(start) }
    }

    fn parse_enum_variant(&mut self) -> Option<EnumVariant> {
        if !self.at_ident() {
            self.expect_ident("enum variant");
            return None;
        }
        let (name, vsp) = self.expect_ident("enum variant");
        let mut fields = Vec::new();
        if self.eat(&TokKind::LParen) {
            while !self.at(&TokKind::RParen) && !self.at_stmt_end() {
                let before = self.pos;
                if self.starts_explicit_type()
                    && !(self.at_ident() && self.peek(1).kind == TokKind::Colon)
                {
                    let fsp = self.cur().span;
                    let ty = self.parse_type();
                    fields.push(mk_field(format!("_{}", fields.len()), ty, false, self.span_from(fsp)));
                    self.eat(&TokKind::Comma);
                } else {
                    self.parse_field_group(&mut fields, true);
                }
                if self.pos == before {
                    self.bump();
                }
            }
            self.expect(&TokKind::RParen, "`)`");
        }
        Some(EnumVariant { name, fields, span: self.span_from(vsp) })
    }

    fn parse_iface(&mut self, start: Span, doc: String) -> Decl {
        self.bump();
        let (name, _) = self.expect_ident("interface name");
        let methods = self.parse_framed(ITEMS_OPTS, Self::parse_iface_method);
        Decl::Iface { name, methods, doc, span: self.span_from(start) }
    }

    fn parse_iface_method(&mut self) -> Option<IfaceMethod> {
        let msp = self.cur().span;
        self.eat(&TokKind::Fn);
        let prefix_bang = self.eat(&TokKind::Bang);
        if !self.at_member_ident() {
            self.expected("E019", "interface method name");
            self.recover_method();
            return None;
        }
        let (name, _) = self.expect_member_ident("interface method name");
        let params = self.parse_paren_params(false);
        let ret = self.parse_opt_ret(false);
        let suffix_bang = self.eat(&TokKind::Bang);
        if suffix_bang && self.at_ident() {
            let _ = self.parse_err_set();
        }
        let effects = self.parse_effects(false, false);
        if prefix_bang || suffix_bang {
            self.diags.error("E019", msp, "fallible methods are not allowed in `iface` declarations");
        }
        Some(IfaceMethod { name, params, ret, effects, span: self.span_from(msp) })
    }

    fn parse_err_alias(&mut self, start: Span, doc: String) -> Decl {
        self.bump();
        let (name, _) = self.expect_ident("error alias name");
        self.expect(&TokKind::Eq, "`=`");
        let expr = self.parse_err_set();
        Decl::ErrAlias { name, expr, doc, span: self.span_from(start) }
    }

    fn parse_err_set(&mut self) -> ErrSetExpr {
        let mut set = ErrSetExpr::default();
        let mut remove = false;
        loop {
            let (mut tag, start) = self.expect_ident("error tag");
            if tag.is_empty() { break; }
            if self.at(&TokKind::Dot) && matches!(self.peek(1).kind, TokKind::Ident(_)) { self.bump(); let (member, _) = self.expect_ident("error alias name"); tag.push('.'); tag.push_str(&member); }
            if self.at(&TokKind::LParen) {
                let paren = self.bump().span; if tag.contains('.') { self.diags.error("E010", paren, "qualified error aliases do not take a payload type"); }
                else if remove {
                    self.diags.error("E010", paren, "subtract the bare error tag without its payload type");
                }
                let ty = self.parse_type();
                self.end_payload();
                self.arena.has_payload_type = true;
                if !remove { set.payloads.push((set.add.len(), ty, self.span_from(start))); }
            }
            if remove { set.sub.push(tag); } else { set.add.push(tag); }
            remove = self.eat(&TokKind::Minus);
            if !remove && !self.eat(&TokKind::Pipe) { break; }
        }
        set
    }

    fn parse_opt_decl_type(&mut self) -> Option<TypeExpr> {
        if self.eat(&TokKind::Colon) || (!self.at(&TokKind::Eq) && !self.at_stmt_end()) {
            Some(self.parse_type())
        } else {
            None
        }
    }

    fn parse_const(&mut self, start: Span, doc: String) -> Decl {
        let (name, _) = self.expect_ident("constant name");
        let ty = self.parse_opt_decl_type();
        self.expect(&TokKind::Eq, "`=`");
        let value = self.parse_expr();
        Decl::Const { is_pkg: false, name, ty, value, doc, span: self.span_from(start) }
    }

    fn parse_global(&mut self, start: Span, doc: String) -> Decl {
        let (name, _) = self.expect_ident("global name");
        let ty = self.parse_opt_decl_type();
        let value = self.eat(&TokKind::Eq).then(|| self.parse_expr());
        Decl::Global { name, ty, value, doc, span: self.span_from(start) }
    }

    fn parse_extern(&mut self, start: Span, doc: String) -> Decl {
        if self.eat(&TokKind::Struct) { return self.parse_opaque_struct(start, doc); }
        self.eat(&TokKind::Fn);
        let link_name = if let TokKind::Str(b) = &self.cur().kind {
            let s = String::from_utf8_lossy(b).into_owned();
            self.bump();
            Some(s)
        } else {
            None
        };
        let (name, _) = self.expect_ident("extern function name");
        let params = self.parse_paren_params(false);
        let ret = self.parse_opt_ret(false);
        let effects = self.parse_effects(false, false);
        let (reqs, ens) = self.parse_contracts(false);
        Decl::ExternFn { name, link_name, params, ret, effects, reqs, ens, doc, span: self.span_from(start) }
    }

    fn parse_struct(&mut self, start: Span, packed: bool, doc: String) -> Decl {
        let (name, _) = self.expect_ident("struct name");
        let type_params = self.parse_type_params();
        let mut fields = Vec::new();
        self.parse_framed(ITEMS_OPTS, |p| {
            p.parse_field_group(&mut fields, false);
            None::<()>
        });
        Decl::Struct { is_pkg: false, name, type_params, packed, opaque: false, fields, doc, span: self.span_from(start) }
    }

    /// Parses `a b c` (default uint), `a b c u16`, `a: u16`, `ident byte[16]`, or `p *Task`.
    fn parse_field_group(&mut self, out: &mut Vec<FieldDecl>, stop_at_rparen: bool) {
        let mut pending = Vec::new();
        let mut is_pkg = false;
        while !self.at_stmt_end() && !self.at(&TokKind::RBrace) && !(stop_at_rparen && self.at(&TokKind::RParen)) {
            if !pending.is_empty() && (self.eat(&TokKind::Colon) || self.starts_explicit_type()) {
                let ty = self.parse_type_in(true);
                drain_typed(&mut pending, ty, out, mk_field);
                self.eat(&TokKind::Comma);
                return;
            }
            if !self.at_ident() {
                if pending.is_empty() { self.expected("E011", "field name"); }
                break;
            }
            // An explicit type after `pkg` keeps it a field name. A modifier lasts through this group.
            if !stop_at_rparen && self.at_clause_kw("pkg", false) && matches!(self.peek(1).kind, TokKind::Ident(_))
                && (self.peek(2).kind == TokKind::Colon || !self.starts_type_at(self.pos + 1)
                    || self.peek(2).kind == TokKind::LBrack && self.peek(3).kind == TokKind::RBrack) { self.bump(); is_pkg = true; }
            let (n, sp) = self.expect_ident("field name");
            pending.push((n, is_pkg, sp));
            self.eat(&TokKind::Comma);
        }
        drain_typed(&mut pending, default_uint(), out, mk_field);
    }

    pub(super) fn parse_opt_ret(&mut self, named: bool) -> Option<TypeExpr> {
        if self.pending_gt || self.pending_eq() { return None; }
        let arrow = self.eat(&TokKind::Arrow);
        (arrow || self.starts_explicit_type()).then(|| self.parse_type_in(named))
    }

    pub(super) fn parse_effects(&mut self, closure: bool, named: bool) -> Vec<String> {
        use crate::types::Effects;
        let mut effects = Vec::new();
        if !self.eat(&TokKind::Uses) { return effects; }
        while self.at_ident() && !self.at_clause_kw("req", false) && !self.at_clause_kw("ens", false) && self.peek(1).kind != TokKind::LParen {
            if named && self.at_use_param() { break; }
            // A typed or defaulted parameter may be named `mem`. Only the callback can default to none.
            if named && !effects.is_empty() {
                let default = self.peek(1).kind == TokKind::Eq;
                let mut value = 2;
                while default && self.peek(value).kind == TokKind::LParen { value += 1; }
                if (default && self.peek(value).kind != TokKind::None) || self.peek(1).kind == TokKind::Colon || self.starts_type_at(self.pos + 1) { break; }
            }
            effects.push(self.expect_ident("effect name").0);
            if closure && self.at(&TokKind::Comma) {
                let TokKind::Ident(next) = &self.peek(1).kind else { break };
                if Effects::from_name(next).is_none() || self.starts_type_at(self.pos + 1) { break; }
            }
            if !self.eat(&TokKind::Comma) && !closure {
                let _ = self.eat_pipe_effect_sep();
            }
        }
        effects
    }

    fn parse_contracts(&mut self, skip_nl: bool) -> (Vec<ExprId>, Vec<ExprId>) {
        let (mut reqs, mut ens) = (Vec::new(), Vec::new());
        while self.at_clause_kw("req", false) || self.at_clause_kw("ens", false) {
            let is_req = self.at_clause_kw("req", false);
            self.bump();
            let e = self.parse_expr();
            (if is_req { &mut reqs } else { &mut ens }).push(e);
            if skip_nl {
                self.skip_nl();
            }
        }
        (reqs, ens)
    }

    fn parse_fn(&mut self, start: Span, mut fallible: bool, doc: String) -> FnDecl {
        let (first, _) = self.expect_ident("function name");
        let first_tp = self.parse_type_params();
        let (recv, recv_type_params, name, type_params) = if self.eat(&TokKind::Dot) {
            let (m, _) = self.expect_member_ident("method name");
            (Some(first), first_tp, m, self.parse_type_params())
        } else {
            (None, Vec::new(), first, first_tp)
        };
        let params = self.parse_paren_params(true);
        let ret = self.parse_opt_ret(false);
        let mut err_set = None;
        if self.eat(&TokKind::Bang) {
            fallible = true;
            if self.at_ident() && !(self.cur().ws_before && (self.at_clause_kw("req", true) || self.at_clause_kw("ens", true))) {
                err_set = Some(self.parse_err_set());
            }
        }
        let err_at = self.prev_span.end;
        let effects = self.parse_effects(false, false);
        let header_ends = (err_at, self.prev_span.end);
        let (mut reqs, mut ens) = self.parse_contracts(true);
        let has_ret = ret.as_ref().is_some_and(|t| !matches!(t, TypeExpr::Void));
        let first = if type_params.is_empty() && recv_type_params.is_empty() {
            self.typed_body_start(ret.as_ref(), recv.as_deref())
        } else { None };
        if first.is_some_and(|i| self.starts_local(i)) { self.remove_block_colon(); }
        let body = if self.at(&TokKind::Match) {
            let msp = self.cur().span; vec![self.parse_match_in(msp, has_ret)]
        } else {
            self.parse_fn_body(&mut reqs, &mut ens, has_ret, first.is_some() && self.at(&TokKind::Colon))
        };
        FnDecl {
            is_pkg: false,
            recv, recv_type_params, name, type_params, fallible, params, ret,
            err_set, header_ends, effects, reqs, ens, body, doc, span: self.span_from(start),
        }
    }

    fn parse_fn_body(&mut self, reqs: &mut Vec<ExprId>, ens: &mut Vec<ExprId>, has_ret: bool, typed: bool) -> Vec<StmtId> {
        let (pos, errors) = (self.pos, self.diags.items.len());
        let (mut started, opts) = (false, if has_ret { VAL_BLOCK_OPTS } else { BLOCK_OPTS });
        self.parse_body(FrameOpts { fn_body: true, ..opts }, |p| {
            if !started && p.at_clause_kw("req", true) { p.bump(); reqs.push(p.parse_expr()); return None; }
            if !started && p.at_clause_kw("ens", true) { p.bump(); ens.push(p.parse_expr()); return None; }
            started = true;
            let stmt = p.parse_stmt();
            if typed && has_ret && p.diags.items.len() == errors && p.single_result(pos, stmt) {
                p.report_block_colon(pos);
                while p.eat(&TokKind::Semi) {}
            }
            Some(stmt)
        })
    }

    fn maybe_parse_default(&mut self, allow: bool, out: &mut [Param]) {
        if !self.at(&TokKind::Eq) { return; }
        let eq = self.bump().span;
        // Consume even a forbidden default as one expression before the next parameter.
        let start = self.cur().span;
        let def = self.with_flags(true, false, Self::parse_expr);
        if !allow {
            self.diags.error("E014", eq, "default parameter values are not allowed here");
        } else if let Some(p) = out.last_mut() {
            self.arena.exprs[def.0 as usize].1 = self.span_from(start);
            p.default = Some(def);
        }
    }

    fn at_use_param(&self) -> bool {
        self.at_clause_kw("use", false) && matches!(self.peek(1).kind, TokKind::Ident(_))
    }

    // In a parameter group, the name before a spaced `[]` belongs to the group.
    fn starts_param_type(&self) -> bool {
        self.starts_explicit_type() && !(self.at_ident() && self.peek(1).kind == TokKind::LBrack
            && self.peek(1).ws_before && self.peek(2).kind == TokKind::RBrack)
    }

    fn parse_paren_params(&mut self, allow_defaults: bool) -> Vec<Param> {
        self.expect(&TokKind::LParen, "`(`");
        let mut out = Vec::new();
        let mut pending = Vec::new();
        while !self.at(&TokKind::RParen) && !self.at_stmt_end() {
            // Preserve even untyped `use NAME`. Write `use: T` to name the parameter itself.
            let use_fields = self.at_use_param();
            if use_fields { self.bump(); }
            if use_fields && !pending.is_empty() {
                drain_typed(&mut pending, default_uint(), &mut out, mk_param);
            }
            if !pending.is_empty() && !use_fields && (self.eat(&TokKind::Colon) || self.starts_param_type()) {
                let ty = self.parse_type_in(true);
                drain_typed(&mut pending, ty, &mut out, mk_param);
                self.maybe_parse_default(allow_defaults, &mut out);
                self.eat(&TokKind::Comma);
                continue;
            }
            if self.at_ident() {
                let (n, sp) = self.expect_ident("parameter name");
                pending.push((n, use_fields, sp));
                if self.eat(&TokKind::Colon) || self.starts_param_type() {
                    let ty = self.parse_type_in(true);
                    drain_typed(&mut pending, ty, &mut out, mk_param);
                    self.maybe_parse_default(allow_defaults, &mut out);
                } else if self.at(&TokKind::Eq) {
                    drain_typed(&mut pending, default_uint(), &mut out, mk_param);
                    self.maybe_parse_default(allow_defaults, &mut out);
                }
                self.eat(&TokKind::Comma);
            } else {
                self.unexpected_token("E014", "in parameter list");
                self.bump();
            }
        }
        drain_typed(&mut pending, default_uint(), &mut out, mk_param);
        self.expect(&TokKind::RParen, "`)`");
        out
    }

    pub(super) fn parse_fn_ptr_type(&mut self, named: bool) -> TypeExpr {
        let token = self.bump();
        self.expect(&TokKind::LParen, "`(`");
        let saved_td = self.tdepth(); self.set_tdepth(0);
        let params = self.parse_csv(&TokKind::RParen, |p| Some(p.parse_type()));
        self.set_tdepth(saved_td);
        self.expect(&TokKind::RParen, "`)`");
        let ret = self.parse_opt_ret(named).map(Box::new);
        let TokKind::Ident(kind) = token.kind else { return TypeExpr::FnPtr { params, ret } };
        let effects = if self.pending_gt || self.pending_eq() { Vec::new() } else { self.parse_effects(true, named) };
        TypeExpr::Closure { owned: kind == "OwnedFn", params, ret, effects }
    }
}
