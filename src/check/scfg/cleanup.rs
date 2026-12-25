//! Structural cleanup functions have no checked AST in Stage 0.
//! Lower the same field order, discriminants and reverse loops as drop_emit.qq.
use super::*;

pub(super) fn summary(c: &Checked, sums: &summary::Summary, ty: TyId) -> summary::FnSummary {
    let mut out = summary::FnSummary::default();
    let mut child = |ty, field| {
        if let Some(fid) = c.drops.call(ty) {
            let child = sums.fns[fid.0 as usize];
            out.glob_mut |= child.glob_mut;
            out.glob_p |= child.glob_p & 1;
            if child.close_borrow != 0 { out.close_borrow |= super::ir::slot_bit(field); }
        }
    };
    // Each child cleanup receives storage inside this value in receiver slot zero.
    match *c.types.get(ty) {
        Ty::Struct(id) => for (i, field) in c.types.structs[id.0 as usize].fields.iter().enumerate() {
            child(field.ty, i);
        },
        Ty::Enum(id) => for variant in &c.types.enums[id.0 as usize].variants {
            for (_, ty, _) in &variant.fields { child(*ty, 63); }
        },
        Ty::Opt(inner) | Ty::Array { inner, len: 1.. } => child(inner, 63),
        _ => {}
    }
    out
}

struct Cleanup<'w, 'a> {
    w: &'w mut Walker<'a>,
    ty: TyId,
    locals: Vec<(u32, TyId)>,
}

impl Cleanup<'_, '_> {
    fn emit(&mut self, mut value: ScfgOp) {
        if self.w.cfg.ops.len() >= SC_MAX_OPS { self.w.cfg.failed = true; return; }
        value.block = self.w.block;
        // Generated cleanup expressions have no corresponding source expression.
        value.origin_expr = SC_NO;
        value.span = ScfgSpan::default();
        self.w.cfg.record(value);
    }

    fn value(&mut self, value: ScfgOp) -> u32 {
        let dst = self.w.temp();
        self.emit(ScfgOp { dst, ..value });
        dst
    }

    fn number(&mut self) -> u32 { self.value(op(SC_ASSIGN)) }

    fn read(&mut self, place: u32) -> u32 {
        self.value(op(SC_COPY).data(SC_NO, place, place))
    }

    fn parameter(&mut self) -> u32 {
        let place = self.w.root(SC_ROOT_PARAM, 1);
        self.read(place)
    }

    fn function(&mut self) -> u32 {
        let place = self.w.temp();
        self.read(place)
    }

    fn cast(&mut self, value: u32) -> u32 {
        self.value(op(SC_ASSIGN).data(SC_NO, value, SC_NO))
    }

    fn binary(&mut self, kind: BinOp, left: u32, right: u32) -> u32 {
        self.value(op(SC_ASSIGN).sub(bin_code(kind)).data(SC_NO, left, right))
    }

    fn address(&mut self, offset: u64, inner: TyId) -> u32 {
        let value = self.parameter();
        if offset == 0 {
            return if inner == self.ty { value } else { self.cast(value) };
        }
        let value = self.cast(value);
        let offset = self.number();
        let sum = self.binary(BinOp::Add, value, offset);
        self.cast(sum)
    }

    fn call(&mut self, callee: u32, arg: u32, close: Option<u32>) -> u32 {
        let first = self.w.cfg.values.len() as u32;
        self.w.cfg.values.push(arg);
        if let Some(target) = close { self.value(op(SC_CLOSE).data(SC_NO, target, target).aux(SC_NO)) }
        else { self.value(op(SC_CALL).data(SC_NO, callee, SC_NO).aux(first).targets(1, 0)) }
    }

    fn load(&mut self, offset: u64, ty: TyId) -> u32 {
        let callee = self.function();
        let arg = self.address(offset, ty);
        self.call(callee, arg, None)
    }

    fn declare(&mut self, value: u32, ty: TyId) -> u32 {
        let local = self.w.bind(if self.locals.is_empty() { "i" } else { "tmp" });
        let moved = self.w.facts.owns(ty);
        let place = self.w.next_generation(local, value, moved);
        self.emit(op(if moved { SC_MOVE } else { SC_COPY }).data(place, value, place));
        if self.w.facts.send(ty) { self.emit(op(SC_CHECK_SEND).sub(2).data(SC_NO, place, SC_NO).aux(ty.0)); }
        self.locals.push((local, ty));
        place
    }

    fn field(&mut self, offset: u64, ty: TyId, packed: bool) {
        if self.w.c.drops.call(ty).is_none() { return; }
        let layout = self.w.c.types.layout(ty);
        if packed && layout.align > 1 && layout.size > 0 {
            let value = self.load(offset, ty);
            let local = self.declare(value, ty);
            let callee = self.function();
            let value = self.read(local);
            let address = self.value(op(SC_BORROW).data(SC_NO, value, local).flag(true));
            self.call(callee, address, Some(local));
        } else {
            let callee = self.function();
            let address = self.address(offset, ty);
            self.call(callee, address, Some(address));
        }
    }

    fn fields(&mut self, fields: &[(TyId, u64)], packed: bool) {
        for &(ty, offset) in fields.iter().rev() { self.field(offset, ty, packed); }
    }

    fn go(&mut self, target: u32) {
        self.emit(jump(target, target).aux(SC_NO));
    }

    fn branch(&mut self, cond: u32, yes: u32, no: u32) {
        self.emit(jump(yes, no).data(SC_NO, cond, SC_NO));
    }

    fn optional(&mut self, inner: TyId) {
        if self.w.c.drops.call(inner).is_none() { return; }
        let present = self.load(self.w.c.types.layout(inner).size, self.w.c.types.u8_);
        let zero = self.number();
        let cond = self.binary(BinOp::Ne, present, zero);
        let yes = self.w.cfg.new_block();
        let no = self.w.cfg.new_block();
        let join = self.w.cfg.new_block();
        self.branch(cond, yes, no);
        self.w.block = yes;
        self.field(0, inner, false);
        self.go(join);
        self.w.block = no;
        self.go(join);
        self.w.block = join;
    }

    fn enum_fields(&mut self, tag_ty: TyId, variants: &[Vec<(TyId, u64)>]) {
        let tag = self.load(0, tag_ty);
        let local = self.declare(tag, tag_ty);
        let variants = variants.iter().filter(|fs| fs.iter().any(|(ty, _)| self.w.c.drops.call(*ty).is_some())).collect::<Vec<_>>();
        let Some((first, rest)) = variants.split_first() else { return };
        let left = self.read(local);
        let right = self.number();
        let cond = self.binary(BinOp::Eq, left, right);
        let yes = self.w.cfg.new_block();
        let no = self.w.cfg.new_block();
        let join = self.w.cfg.new_block();
        self.branch(cond, yes, no);
        self.w.block = yes;
        self.fields(first, false);
        self.go(join);
        let mut probe = no;
        for (i, fields) in rest.iter().enumerate() {
            self.w.block = probe;
            let next = if i + 1 < rest.len() { self.w.cfg.new_block() } else { join };
            let left = self.read(local);
            let right = self.number();
            let cond = self.binary(BinOp::Eq, left, right);
            let body = self.w.cfg.new_block();
            self.branch(cond, body, next);
            self.w.block = body;
            self.fields(fields, false);
            self.go(join);
            probe = next;
        }
        self.w.block = probe;
        if !self.w.closed() { self.go(join); }
        self.w.block = join;
    }

    fn array(&mut self, inner: TyId, len: u64) {
        if len == 0 || self.w.c.drops.call(inner).is_none() { return; }
        let initial = self.number();
        let local = self.declare(initial, self.w.c.types.u64_);
        let head = self.w.cfg.new_block();
        let body = self.w.cfg.new_block();
        let done = self.w.cfg.new_block();
        self.go(head);
        self.w.block = head;
        let left = self.read(local);
        let right = self.number();
        let cond = self.binary(BinOp::Gt, left, right);
        self.branch(cond, body, done);
        self.w.block = body;
        self.emit(op(SC_ASSIGN).sub(3).data(local, local, local).aux(1));
        let local = self.w.next_generation(local, local, false);
        let callee = self.function();
        let value = self.parameter();
        let stride = self.w.c.types.layout(inner).size;
        let address = if stride == 0 { self.cast(value) } else {
            let value = self.cast(value);
            let index = self.read(local);
            let offset = if stride == 1 { index } else {
                let stride = self.number();
                self.binary(BinOp::Mul, index, stride)
            };
            let sum = self.binary(BinOp::Add, value, offset);
            self.cast(sum)
        };
        self.call(callee, address, Some(address));
        self.go(head);
        self.w.block = done;
    }
}

impl Walker<'_> {
    pub(super) fn cleanup_body(&mut self, ty: TyId) {
        for t in self.params().iter().map(|p| p.1).chain([self.ret]) {
            if self.facts.send(t) { self.point(None, self.source_span, op(SC_CHECK_SEND).sub(2).aux(t.0)); }
        }
        let mut lower = Cleanup { w: self, ty, locals: Vec::new() };
        match lower.w.c.types.get(ty) {
            Ty::Struct(id) => {
                let info = &lower.w.c.types.structs[id.0 as usize];
                let packed = info.packed;
                let fields = info.fields.iter().map(|f| (f.ty, f.offset)).collect::<Vec<_>>();
                lower.fields(&fields, packed);
            }
            Ty::Enum(id) => {
                let en = &lower.w.c.types.enums[id.0 as usize];
                let tag_ty = en.tag_ty(&lower.w.c.types);
                let variants = en.variants.iter().map(|v| v.fields.iter().map(|(_, ty, offset)| (*ty, *offset)).collect()).collect::<Vec<_>>();
                lower.enum_fields(tag_ty, &variants);
            }
            Ty::Opt(inner) => lower.optional(*inner),
            Ty::Array { inner, len } => lower.array(*inner, *len),
            _ => lower.w.cfg.failed = true,
        }
        for (place, ty) in lower.locals.into_iter().rev() {
            if lower.w.facts.owns(ty) { lower.w.point(None, lower.w.source_span, op(SC_DROP).data(SC_NO, SC_NO, place).aux(SC_NO)); }
        }
        if !lower.w.closed() {
            lower.w.point(None, lower.w.source_span, op(SC_EXIT).sub(SC_RETURN).aux(SC_NO));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::{Arena, Program};
    use crate::span::DiagBag;

    #[test]
    fn generated_cleanup_plans_preserve_structure_and_source_origins() {
        let src = concat!(
            "struct Leaf: n uint\nLeaf.close(): n=0\n",
            "struct Plain: first Leaf, second Leaf\n",
            "packed struct Packed: prefix byte, value Leaf\n",
            "enum Choice: Empty, One(Leaf), Pair(Leaf,Leaf), Count(uint)\n",
            "struct Nested: first Plain, more Leaf[2]\n",
            "f():\n p=Plain{Leaf{1},Leaf{2}}\n q=Packed{1,Leaf{3}}\n",
            " e=Choice.Pair(Leaf{4},Leaf{5})\n o ?Leaf=Leaf{6}\n",
            " a Leaf[2]=[Leaf{7},Leaf{8}]\n",
            " n=Nested{Plain{Leaf{9},Leaf{10}},[Leaf{11},Leaf{12}]}\n",
            " drop_val(&p)\n drop_val(&q)\n drop_val(&e)\n",
            " drop_val(&o)\n drop_val(&a)\n drop_val(&n)\n",
        );
        let mut sm = SourceMap::new();
        let file = sm.add("test.qq", None, src.into());
        let mut diags = DiagBag::default();
        let mut arena = Arena::default();
        let tokens = crate::lexer::lex(file, src, &mut diags);
        let module = crate::parser::parse_module("test".into(), file, &tokens, &mut arena, &mut diags);
        let c = crate::check::check(Program { arena, modules: vec![module] }, &sm, &mut diags);
        assert!(!diags.has_errors(), "{}", diags.render_json(&sm));
        let facts = Facts::new(&c);
        let mut shapes = Vec::new();
        for (&fid, &ty) in &c.drops.helpers {
            let sig = &c.fns[fid.0 as usize];
            let cfg = lower_fn(&c, &sm, &facts, sig, &[]);
            assert!(!cfg.failed);
            assert!(cfg.ops.iter().all(|op| op.origin_expr == SC_NO));
            assert!(cfg.ops.iter().filter(|op| op.span.line == 0).all(|op| op.span == ScfgSpan::default()));
            let name = match *c.types.get(ty) {
                Ty::Struct(id) => c.types.structs[id.0 as usize].name.as_str(),
                Ty::Enum(_) => "enum", Ty::Opt(_) => "optional", Ty::Array { .. } => "array",
                _ => panic!("unexpected structural cleanup type"),
            };
            if name == "Packed" {
                let close = cfg.ops.iter().find(|op| op.kind == SC_CLOSE).unwrap();
                assert_eq!(cfg.places[close.place as usize].root_kind, SC_ROOT_LOCAL);
            }
            shapes.push((name, cfg.ops.len(), cfg.blocks.len()));
        }
        shapes.sort_unstable();
        assert_eq!(shapes, [("Nested", 12, 1), ("Packed", 14, 1), ("Plain", 12, 1),
            ("array", 19, 4), ("enum", 37, 5), ("optional", 17, 4)]);
    }
}
