pub(crate) mod visit;
mod ops;
mod visibility;
pub use visibility::FieldDecl;
pub use ops::{AssignOp, BinOp, UnOp};

use crate::span::{FileId, Span};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ExprId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StmtId(pub u32);

#[derive(Debug, Clone, Default)]
pub struct Arena {
    pub exprs: Vec<(Expr, Span)>,
    pub stmts: Vec<(Stmt, Span)>,
    pub has_payload_type: bool,
    pub fail_payloads: std::collections::HashMap<StmtId, ExprId>,
}

impl Arena {
    pub fn expr(&mut self, e: Expr, span: Span) -> ExprId {
        let id = ExprId(self.exprs.len() as u32);
        self.exprs.push((e, span));
        id
    }

    pub fn stmt(&mut self, s: Stmt, span: Span) -> StmtId {
        let id = StmtId(self.stmts.len() as u32);
        self.stmts.push((s, span));
        id
    }

    pub fn get_expr(&self, id: ExprId) -> (&Expr, Span) {
        let (e, s) = &self.exprs[id.0 as usize];
        (e, *s)
    }

    pub(crate) fn presence_operand(&self, lhs: ExprId, rhs: ExprId) -> Option<ExprId> {
        if matches!(self.get_expr(lhs).0, Expr::None) { Some(rhs) }
        else if matches!(self.get_expr(rhs).0, Expr::None) { Some(lhs) }
        else { None }
    }

    pub fn get_stmt(&self, id: StmtId) -> (&Stmt, Span) {
        let (st, s) = &self.stmts[id.0 as usize];
        (st, *s)
    }
}

#[derive(Debug, Clone)]
pub struct Module {
    pub name: String,
    pub file: FileId,
    pub is_std: bool,
    pub has_pkg: bool,
    pub origin: u32,
    pub imports: Vec<ImportDecl>,
    pub decls: Vec<Decl>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportItems {
    None,
    All,
    List(Vec<(String, Span)>),
}

#[derive(Debug, Clone)]
pub struct ImportDecl {
    /// Module selected by the loader. Import paths need not have unique stems.
    pub target: Option<usize>,
    pub path: String,
    /// Optional local alias (defaults to last path segment).
    pub alias: Option<String>,
    /// Optional unqualified import items (`import mod.*` or `import mod: A, B`).
    pub items: ImportItems,
    pub reexport: bool,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct Program {
    pub arena: Arena,
    pub modules: Vec<Module>,
}

#[derive(Debug, Clone)]
pub enum Decl {
    Const {
        is_pkg: bool,
        name: String,
        ty: Option<TypeExpr>,
        value: ExprId,
        doc: String,
        span: Span,
    },
    /// Module-level mutable global (`mut x = 0`, `mut buf byte[4096]`, `mut p *T = 0 as *T`).
    Global {
        name: String,
        ty: Option<TypeExpr>,
        value: Option<ExprId>,
        doc: String,
        span: Span,
    },
    Struct {
        is_pkg: bool,
        name: String,
        type_params: Vec<String>,
        packed: bool,
        opaque: bool,
        fields: Vec<FieldDecl>,
        doc: String,
        span: Span,
    },
    Enum {
        is_pkg: bool,
        non_exhaustive: bool,
        name: String,
        type_params: Vec<String>,
        variants: Vec<EnumVariant>,
        doc: String,
        span: Span,
    },
    /// Structural dynamic-dispatch interface (`iface Writer:\n write(p const *byte, n uint) int`).
    Iface {
        name: String,
        methods: Vec<IfaceMethod>,
        doc: String,
        span: Span,
    },
    ErrAlias {
        name: String,
        expr: ErrSetExpr,
        doc: String,
        span: Span,
    },
    ExternFn {
        name: String,
        link_name: Option<String>,
        params: Vec<Param>,
        ret: Option<TypeExpr>,
        effects: Vec<String>,
        reqs: Vec<ExprId>,
        ens: Vec<ExprId>,
        doc: String,
        span: Span,
    },
    Fn(FnDecl),
    Test {
        name: String,
        body: Vec<StmtId>,
        span: Span,
    },
}

#[derive(Debug, Clone)]
pub struct IfaceMethod {
    pub name: String,
    pub params: Vec<Param>,
    pub ret: Option<TypeExpr>,
    pub effects: Vec<String>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct EnumVariant {
    pub name: String,
    pub fields: Vec<FieldDecl>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct Param {
    pub name: String,
    pub ty: TypeExpr,
    pub use_fields: bool,
    pub default: Option<ExprId>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct FnDecl {
    pub is_pkg: bool,
    pub recv: Option<String>,
    pub recv_type_params: Vec<String>,
    pub name: String,
    pub type_params: Vec<String>,
    pub fallible: bool,
    pub params: Vec<Param>,
    pub ret: Option<TypeExpr>,
    pub err_set: Option<ErrSetExpr>,
    pub header_ends: (u32, u32), // byte ends of the error and effect clauses
    pub effects: Vec<String>,
    pub reqs: Vec<ExprId>,
    pub ens: Vec<ExprId>,
    pub body: Vec<StmtId>,
    pub doc: String,
    pub span: Span,
}

#[derive(Debug, Clone, Default)]
pub struct ErrSetExpr {
    pub add: Vec<String>,
    pub payloads: Vec<(usize, TypeExpr, Span)>,
    pub sub: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TypeExpr {
    Named(String),
    Qual(String, String),
    Generic {
        module: Option<String>,
        name: String,
        args: Vec<TypeExpr>,
    },
    Ptr {
        is_const: bool,
        inner: Box<TypeExpr>,
    },
    Slice { is_const: bool, inner: Box<TypeExpr> },
    /// Fixed array with an integer, a constant name or a layout/length property.
    Array {
        inner: Box<TypeExpr>,
        len: ArrayLen,
    },
    Opt(Box<TypeExpr>),
    FnPtr {
        params: Vec<TypeExpr>,
        ret: Option<Box<TypeExpr>>,
    },
    Closure {
        owned: bool,
        params: Vec<TypeExpr>,
        ret: Option<Box<TypeExpr>>,
        effects: Vec<String>,
    },
    Tuple(Vec<TypeExpr>),
    Void,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ArrayLen {
    Lit(u64),
    Const(String),
    Prop(String, String),
    Expr(ExprId),
}

#[derive(Debug, Clone)]
pub enum GuardAction {
    Fail(String),
    Return(Option<ExprId>),
    Break,
    Continue,
}

#[derive(Debug, Clone)]
pub enum Pattern {
    Wild,
    Bool(bool),
    Int(i128),
    Char(u8),
    Str(Vec<u8>),
    Range {
        lo: i128,
        hi: i128,
        inclusive: bool,
    },
    /// Variant or constant identifier (with optional leading `.` and optional payload bindings).
    Variant {
        name: String,
        dot: bool,
        binds: Vec<String>,
    },
    Or(Vec<Pattern>),
}

#[derive(Debug, Clone)]
pub struct MatchArm {
    pub pat: Pattern,
    pub body: Vec<StmtId>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub enum Stmt {
    Assign {
        target: ExprId,
        op: AssignOp,
        value: ExprId,
    },
    IncDec {
        target: ExprId,
        inc: bool,
    },
    DeclVar {
        name: String,
        /// Absent for a contextual let binding with a required fallback exit.
        ty: Option<TypeExpr>,
        value: Option<ExprId>,
    },
    Expr(ExprId),
    Return(Option<ExprId>),
    Fail(String),
    Guard {
        cond: ExprId,
        action: GuardAction,
    },
    Break,
    Continue,
    If {
        cond_bind: Option<String>,
        cond: ExprId,
        then_body: Vec<StmtId>,
        elifs: Vec<(Option<String>, ExprId, Vec<StmtId>)>,
        else_body: Vec<StmtId>,
    },
    While {
        bind: Option<String>,
        cond: ExprId,
        invs: Vec<ExprId>,
        body: Vec<StmtId>,
    },
    ForRange {
        var: String,
        start: ExprId,
        end: ExprId,
        inclusive: bool,
        filter: Option<ExprId>,
        invs: Vec<ExprId>,
        body: Vec<StmtId>,
    },
    ForIter {
        idx_var: Option<String>,
        var: String,
        iter: ExprId,
        filter: Option<ExprId>,
        invs: Vec<ExprId>,
        body: Vec<StmtId>,
    },
    Match {
        scrut: ExprId,
        arms: Vec<MatchArm>,
    },
    Defer(Vec<StmtId>),
    Trust {
        is_arena: bool,
        body: Vec<StmtId>,
    },
    With(ExprId),
    UseBind {
        name: String,
        value: ExprId,
    },
    Unpack {
        names: Vec<String>,
        value: ExprId,
        shadow: bool,
    },
}

#[derive(Debug, Clone)]
pub struct CallArg {
    pub name: Option<String>,
    pub value: ExprId,
}

#[derive(Debug, Clone)]
pub struct LitField {
    pub name: Option<String>,
    /// Byte offset of the field name in the literal's file, excluding a shorthand '='.
    pub name_start: u32,
    pub value: ExprId,
}

impl LitField {
    pub(crate) fn key_span(&self, file: FileId, value: Span) -> Span {
        let start = self.name_start as usize;
        self.name.as_ref().map_or(value, |n| Span::new(file, start, start + n.len()))
    }
}

#[derive(Debug, Clone)]
pub struct CatchArm {
    /// Empty for a wildcard, otherwise literal error tags sharing one body.
    pub tags: Vec<String>,
    pub is_payload: bool,
    pub bind: Option<String>,
    pub body: Vec<StmtId>,
}

#[derive(Debug, Clone)]
pub struct LambdaParam {
    pub name: String,
    pub ty: Option<TypeExpr>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub enum FPart { Lit(Vec<u8>), Expr(ExprId, u32) }

#[derive(Debug, Clone)]
pub enum Expr {
    Int(u64),
    Float(f64),
    Bool(bool),
    Char(u8),
    Str(Vec<u8>),
    FStr(Vec<FPart>),
    None,
    Ident(String),
    DotIdent(String),
    ArrayLit(Vec<ExprId>),
    Unary {
        op: UnOp,
        inner: ExprId,
    },
    Binary {
        op: BinOp,
        lhs: ExprId,
        rhs: ExprId,
    },
    ChainedCmp {
        vals: Vec<ExprId>,
        ops: Vec<BinOp>,
    },
    InList {
        val: ExprId,
        items: Vec<ExprId>,
    },
    Call {
        callee: ExprId,
        type_args: Vec<TypeExpr>,
        args: Vec<CallArg>,
    },
    Field {
        base: ExprId,
        name: String,
    },
    Index {
        base: ExprId,
        idx: ExprId,
        checked: bool,
    },
    Slice {
        base: ExprId,
        start: Option<ExprId>,
        end: Option<ExprId>,
    },
    Cast {
        ty: TypeExpr,
        inner: ExprId,
    },
    StructLit {
        ty: Option<TypeExpr>,
        fields: Vec<LitField>,
    },
    IfExpr {
        cond_bind: Option<String>,
        cond: ExprId,
        then_body: Vec<StmtId>,
        elifs: Vec<(Option<String>, ExprId, Vec<StmtId>)>,
        else_body: Vec<StmtId>,
    },
    MatchExpr {
        scrut: ExprId,
        arms: Vec<MatchArm>,
    },
    Trust {
        is_arena: bool,
        body: Vec<StmtId>,
    },
    Try(ExprId),
    Catch {
        inner: ExprId,
        arms: Vec<CatchArm>,
        propagate: bool,
    },
    Coalesce {
        lhs: ExprId,
        rhs: ExprId,
    },
    AddrOf(ExprId),
    Deref(ExprId),
    GenericRef {
        base: ExprId,
        type_args: Vec<TypeExpr>,
    },
    Lambda {
        params: Vec<LambdaParam>,
        body: Vec<StmtId>,
        move_captures: bool,
    },
}
