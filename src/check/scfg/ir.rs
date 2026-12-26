//! Flat records and stable operation codes shared with selfhost/src/scfg_ir.qq.
use crate::ast::{AssignOp, BinOp, Expr, ExprId, Stmt};
use crate::span::Span;
use super::super::fx::FxMap;

pub const SC_ASSIGN: u8 = 1;
pub const SC_MOVE: u8 = 2;
pub const SC_COPY: u8 = 3;
pub const SC_BORROW: u8 = 4;
pub const SC_SWAP: u8 = 5;
pub const SC_CALL: u8 = 6;
pub const SC_CLOSE: u8 = 7;
pub const SC_DROP: u8 = 8;
pub const SC_UNINIT: u8 = 9;
pub const SC_CHECK_SEND: u8 = 10;
pub const SC_TRUST: u8 = 11;
pub const SC_EXIT: u8 = 12;
pub const SC_CHECK_CLOSURE_RETURN: u8 = 13;

// SC_ASSIGN stores a borrowed view. Its aux field carries the destination type.
pub const SC_VIEW_STORE: u8 = 1;
pub const SC_COPY_ADDRESS: u8 = 2;
// SC_COPY flags describe consumption at the typed projection, before any surrounding cleanup.
pub const SC_TAKE_PLACE: u8 = 1;
pub const SC_TAKE_FIELD: u8 = 2;
pub const SC_RETURN_FIELD: u8 = 3;
pub const SC_CONST_PAYLOAD: u8 = 4;
pub const SC_ENUM_PAYLOAD: u8 = 5;
pub const SC_BIND_INTERIOR: u8 = 6;
pub const SC_BIND_PAYLOAD: u8 = 7;
pub const SC_TAKE_GLOBAL: u8 = 8;
pub const SC_TAKE_CAPTURE: u8 = 10;

pub const SC_RETURN: u8 = 1;
pub const SC_BRANCH: u8 = 2;
pub const SC_PROPAGATE: u8 = 1;
// Boolean branches use aux for the condition. Match tests and short-circuit
// probes have different edge meanings and never carry this flag.
pub const SC_GUARD: u8 = 2;
pub const SC_TRUST_ENTER: u8 = 3;
pub const SC_TRUST_EXIT: u8 = 4;
pub const SC_UNINIT_WRITE: u8 = 5;
pub const SC_UNINIT_TAKE: u8 = 6;

pub const SC_ROOT_LOCAL: u8 = 1;
pub const SC_ROOT_PARAM: u8 = 2;
pub const SC_ROOT_GLOBAL: u8 = 3;
pub const SC_ROOT_TEMP: u8 = 4;
pub const SC_ROOT_CONST: u8 = 5;
pub const SC_CAPTURE_BASE: u64 = 100_000;
pub const SC_PROJ_FIELD: u8 = 1;
pub const SC_PROJ_INDEX: u8 = 2;
pub const SC_PROJ_DEREF: u8 = 3;
pub const SC_NO: u32 = u32::MAX;
pub const SC_MAX_OPS: usize = 100_000;

// Slot zero is the receiver. Slot 63 joins every remaining argument.
pub fn slot_bit(slot: usize) -> u64 { 1u64 << slot.min(63) }

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScfgSpan {
    pub file: u32,
    pub line: u32,
    pub col: u32,
    pub start: u32,
    pub end: u32,
    pub has_end: bool,
}

impl ScfgSpan {
    pub fn from_span(span: Span, line: usize, col: usize) -> Self {
        Self { file: span.file.0, line: line as u32, col: col as u32, start: span.start, end: span.end, has_end: span.end != 0 }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScfgProjection {
    pub kind: u8,
    pub value: u32,
    pub origin_expr: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScfgPlace {
    pub root_kind: u8,
    pub root: u32,
    pub generation: u32,
    pub projection_start: u32,
    pub projection_len: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScfgOp {
    pub kind: u8,
    pub subkind: u8,
    pub block: u32,
    pub origin_expr: u32,
    pub span: ScfgSpan,
    pub dst: u32,
    pub src: u32,
    pub place: u32,
    pub aux: u32,
    pub target: u32,
    pub target2: u32,
    pub flags: u8,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScfgBlock {
    pub id: u32,
    pub op_count: u32,
    pub terminator_op: u32,
    // One-based predecessor op, zero before the first edge, SC_NO at joins.
    pub incoming: u32,
    pub closed: bool,
    pub in_expression: bool,
}

// Rebased bindings of callbacks inherited from an enclosing function.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScfgBinding {
    pub origin_expr: u32,
    pub span: ScfgSpan,
    pub key: u64,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Scfg {
    pub inherited: Vec<ScfgBinding>,
    pub fn_id: u32,
    pub global_id: u32,
    pub is_global: bool,
    pub entry: u32,
    pub ops: Vec<ScfgOp>,
    pub blocks: Vec<ScfgBlock>,
    pub places: Vec<ScfgPlace>,
    pub projections: Vec<ScfgProjection>,
    pub values: Vec<u32>,
    pub expr_places: FxMap<u32, u32>,
    pub expr_seen: u32,
    pub stmt_seen: u32,
    pub failed: bool,
}

impl Scfg {
    pub fn function<'a>(&self, c: &'a super::Checked) -> Option<&'a super::FnSig> {
        if self.is_global { None } else { c.fns.get(self.fn_id as usize) }
    }

    pub fn new(fn_id: u32) -> Self {
        let mut cfg = Self { fn_id, entry: 0, ..Self::default() };
        cfg.blocks.push(ScfgBlock { id: 0, terminator_op: SC_NO, ..ScfgBlock::default() });
        cfg
    }

    pub fn new_block(&mut self) -> u32 {
        let id = self.blocks.len() as u32;
        self.blocks.push(ScfgBlock { id, terminator_op: SC_NO, ..ScfgBlock::default() });
        id
    }

    pub fn record(&mut self, op: ScfgOp) {
        let index = self.ops.len() as u32;
        if op.kind == SC_EXIT && op.subkind == SC_BRANCH {
            let mut edge = |target: u32| {
                if let Some(block) = self.blocks.get_mut(target as usize) {
                    block.incoming = if block.incoming == 0 { index + 1 } else { SC_NO };
                }
            };
            edge(op.target);
            if op.target2 != op.target { edge(op.target2); }
        }
        if let Some(block) = self.blocks.get_mut(op.block as usize) {
            block.op_count += 1;
            if op.kind == SC_EXIT && matches!(op.subkind, SC_RETURN | SC_BRANCH) {
                block.terminator_op = index;
                block.closed = true;
            }
        }
        self.ops.push(op);
    }

    pub fn add_place(&mut self, place: ScfgPlace) -> u32 {
        let id = self.places.len() as u32;
        self.places.push(place);
        id
    }

    pub fn project(&mut self, base: u32, projection: ScfgProjection) -> u32 {
        let Some(p) = self.places.get(base as usize).copied() else { self.failed = true; return SC_NO };
        let start = self.projections.len() as u32;
        let parent = p.projection_start as usize;
        self.projections.extend_from_within(parent..parent + p.projection_len as usize);
        self.projections.push(projection);
        self.add_place(ScfgPlace { projection_start: start, projection_len: p.projection_len + 1, ..p })
    }
}

pub fn op(kind: u8) -> ScfgOp {
    ScfgOp { kind, dst: SC_NO, src: SC_NO, place: SC_NO, origin_expr: SC_NO, ..ScfgOp::default() }
}

pub fn jump(yes: u32, no: u32) -> ScfgOp {
    op(SC_EXIT).sub(SC_BRANCH).targets(yes, no)
}

impl ScfgOp {
    pub fn sub(mut self, n: u8) -> Self { self.subkind = n; self }
    pub fn data(mut self, dst: u32, src: u32, place: u32) -> Self {
        self.dst = dst;
        self.src = src;
        self.place = place;
        self
    }
    pub fn guard(mut self, id: ExprId) -> Self { self.flags = SC_GUARD; self.aux = id.0; self }
    pub fn aux(mut self, n: u32) -> Self { self.aux = n; self }
    pub fn targets(mut self, first: u32, second: u32) -> Self {
        self.target = first;
        self.target2 = second;
        self
    }
    pub fn flag(mut self, bit: bool) -> Self { self.flags = bit as u8; self }
}

// Exhaustive matches keep the coverage masks in the same order as ast.qq.
pub fn expr_kind(e: &Expr) -> u32 {
    match e {
        Expr::Int(_) => 1, Expr::Float(_) => 2, Expr::Bool(_) => 3, Expr::Char(_) => 4,
        Expr::Str(_) => 5, Expr::None => 6, Expr::Ident(_) => 7, Expr::DotIdent(_) => 8,
        Expr::Unary { .. } => 9, Expr::Binary { .. } => 10, Expr::ChainedCmp { .. } => 11,
        Expr::InList { .. } => 12, Expr::Cast { .. } => 13, Expr::AddrOf(_) => 14,
        Expr::Deref(_) => 15, Expr::Field { .. } => 16, Expr::Call { .. } => 17, Expr::Index { .. } => 18,
        Expr::Slice { .. } => 19, Expr::StructLit { .. } => 20, Expr::ArrayLit(_) => 21,
        Expr::IfExpr { .. } => 22, Expr::MatchExpr { .. } => 23, Expr::Try(_) => 24, Expr::Catch { .. } => 25,
        Expr::Coalesce { .. } => 26, Expr::Trust { .. } => 27, Expr::GenericRef { .. } => 28,
        Expr::Lambda { .. } => 29, Expr::FStr(_) => 30,
    }
}

pub fn stmt_kind(st: &Stmt) -> u32 {
    match st {
        Stmt::Expr(_) => 1, Stmt::DeclVar { .. } => 2, Stmt::Assign { .. } => 3,
        Stmt::IncDec { .. } => 4, Stmt::Return(_) => 5, Stmt::Fail(_) => 6, Stmt::Guard { .. } => 7,
        Stmt::Break => 8, Stmt::Continue => 9, Stmt::If { .. } => 10, Stmt::While { .. } => 11,
        Stmt::ForRange { .. } => 12, Stmt::ForIter { .. } => 13, Stmt::Match { .. } => 14,
        Stmt::Defer(_) => 15, Stmt::With(_) => 16, Stmt::UseBind { .. } => 17,
        Stmt::Trust { .. } => 18, Stmt::Unpack { .. } => 19,
    }
}

pub fn op_code(op: AssignOp) -> u8 {
    match op {
        AssignOp::Set => 1, AssignOp::Add => 2, AssignOp::Sub => 3, AssignOp::Mul => 4,
        AssignOp::Div => 5, AssignOp::Rem => 6, AssignOp::And => 7, AssignOp::Or => 8,
        AssignOp::Xor => 9, AssignOp::Shl => 10, AssignOp::Shr => 11, AssignOp::QQ => 12,
        AssignOp::Max => 13, AssignOp::Min => 14,
    }
}

pub fn bin_code(op: BinOp) -> u8 {
    match op {
        BinOp::LogOr => 1,
        BinOp::LogAnd => 2,
        BinOp::Eq => 3,
        BinOp::Ne => 4,
        BinOp::Lt => 5,
        BinOp::Le => 6,
        BinOp::Gt => 7,
        BinOp::Ge => 8,
        BinOp::Or => 9,
        BinOp::Xor => 10,
        BinOp::And => 11,
        BinOp::Shl => 12,
        BinOp::Shr => 13,
        BinOp::Add => 14,
        BinOp::Sub => 15,
        BinOp::Mul => 16,
        BinOp::Div => 17,
        BinOp::Rem => 18,
    }
}
