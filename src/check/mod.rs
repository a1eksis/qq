mod agg_eq;
mod builtin;
mod call;
mod capture;
mod closure;
mod collect;
mod compat;
mod consts;
mod defaults;
mod destruction;
mod destruction_masks;
mod drop_borrow;
mod drop_fresh;
mod drop_projection;
mod eff_blame;
mod effects;
mod erased;
mod erased_lower;
mod err_payload;
mod expr;
mod ffi;
mod fstr;
mod fx;
mod imports;
mod reexport;
pub(crate) mod implicit;
mod infer;
mod iter_desugar;
mod iter_view;
mod lambda;
mod layout;
mod locals;
mod mono;
mod opaque;
mod mono_name;
mod numeric;
mod owned;
mod owned_safety;
mod patterns;
mod reach;
mod reflect;
mod reflect_exp;
mod reserve;
mod safety;
mod safety_alias;
mod safety_arena;
mod safety_borrow;
mod safety_cache;
mod safety_defer;
mod safety_expr;
mod safety_field;
mod safety_must;
mod safety_path;
mod safety_pointer;
mod view_coerce;
mod safety_stack;
mod safety_state;
mod safety_sum;
mod safety_util;
mod sigs;
mod stmt;
mod suggest;
mod validate;
mod validate_const;
mod validate_const_value;
mod validate_expr;
mod validate_facts;
mod validate_frame;
pub(crate) mod scfg;

use crate::ast::*;
use crate::mir::RuntimeFn;
use crate::span::{DiagBag, SourceMap, Span};
use crate::types::*;
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Builtin {
    Assert,
    Trap,
    ComptimeError,
    Load,
    Store,
    MemZero,
    MemCopy,
    AlignUp,
    SizeOf,
    AlignOf,
    Arg,      // arg(i) str  (combines ArgPtr + ArgLen)
    Getenv,   // getenv(name str) ?str
    ReadDir,  // sys_read_dir(path str) ?str
    RealPath, // sys_realpath(path str) ?str
    AsmU32(u32),
    DropVal(Option<FnId>),
    Cast(TyId),
    Rt(RuntimeFn),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FStrMode { Owned, ArgGuard, ViewHeap, ViewStack }

#[derive(Debug, Clone)]
pub enum ExprRes {
    Local(String),
    Global(GlobalId),
    SelfField(StructId, usize),
    WithField(String, StructId, usize),
    Const(u64),
    FloatConst(f64),
    ConstStr(u32),
    ConstArray(u32),
    EnumVal(EnumId, u32),
    EnumConstruct(EnumId, u32),
    Fn(FnId),
    FnVal(FnId),
    ExternFn(ExternId),
    MethodCall { recv: ExprId, func: FnId },
    IfaceCall { recv: ExprId, iface: IfaceId, method: usize },
    Builtin(Builtin),
    TypeSize(u64),
    TypeAlign(u64),
    FieldAccess(StructId, usize),
    SliceLen,
    SlicePtr,
    None,
    OptTry,
    FStr { buf_new: FnId, parts: Vec<FnId>, close_fn: Option<FnId>, mode: FStrMode },
    PushFStr {
        recv: Option<ExprId>,
        push_fn: FnId,
        buf_sid: StructId,
        buf_new: FnId,
        push_buf: FnId,
        close_fn: FnId,
        parts: Vec<FnId>,
        need_alias_check: bool,
    },
    Closure { thunk: FnId, captures: Vec<(String, Option<usize>, bool)> },
    Capture(usize, bool),
}

#[derive(Debug, Clone)]
pub struct ConstArrayInfo {
    pub module: usize,
    pub name: String,
    pub ty: TyId,
    pub align: u32,
    pub bytes: Vec<u8>,
    pub is_private: bool,
}

#[derive(Debug, Clone)]
pub struct GlobalInfo {
    pub id: GlobalId,
    pub module: usize,
    pub name: String,
    pub ty: TyId,
    pub offset: u32,
    pub init: Option<ExprId>,
    pub is_private: bool,
    pub doc: String,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct ExternInfo {
    pub id: ExternId,
    pub module: usize,
    pub name: String,
    pub link_name: String,
    pub params: Vec<(String, TyId)>,
    pub ret: TyId,
    pub effects: Effects,
    pub reqs: Vec<ExprId>,
    pub ens: Vec<ExprId>,
    pub is_private: bool,
    pub doc: String,
    pub span: Span,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct CheckOpts {
    pub warn_leaks: bool,
    pub freestanding: bool,
    pub stack_limit: Option<u64>,
    pub safety_cfg_cutover: bool,
    pub library_mode: bool,
}

#[derive(Debug, Clone)]
pub struct FnSig {
    pub id: FnId,
    pub module: usize,
    pub recv: Option<StructId>,
    pub recv_enum: Option<EnumId>,
    pub name: String,
    pub params: Vec<(String, TyId, bool)>,
    pub defaults: Vec<Option<ExprId>>,
    pub ret: TyId,
    pub ret_inferred: bool,
    pub fallible: bool,
    pub errs_explicit: Option<ErrSet>,
    pub errs: ErrSet,
    pub declared_effects: Effects,
    pub inferred_effects: Effects,
    pub is_test: bool,
    pub is_private: bool,
    pub is_mono: bool,
    pub has_trust: bool,
    pub has_arena_trust: bool,
    pub trust_blocks: u32,
    pub sole_write: bool,
    pub doc: String,
    pub span: Span,
}

impl FnSig {
    // Only the last _ is directly addressable. Earlier use parameters still supply fields.
    fn param_binding(params: &[Param], i: usize) -> String {
        let p = &params[i];
        if p.use_fields && p.name == "_" && params[i + 1..].iter().any(|next| next.name == "_") {
            format!("$use${i}")
        } else { p.name.clone() }
    }

    fn param_name(binding: &str) -> &str {
        if binding.starts_with("$use$") { "_" } else { binding }
    }

    fn param_index(&self, name: &str) -> Option<usize> {
        self.params.iter().position(|p| Self::param_name(&p.0) == name)
    }

    #[inline]
    pub fn default_of(&self, i: usize) -> Option<ExprId> {
        self.defaults.get(i).copied().flatten()
    }

    pub fn display_name(&self, types: &TypeArena) -> String {
        if self.is_test {
            return format!("test \"{}\"", self.name);
        }
        if let Some(sid) = self.recv {
            if types.owned_invoke(sid).is_some() { return "closure".into(); }
            return format!("{}.{}", types.structs[sid.0 as usize].name, self.name);
        }
        if let Some(eid) = self.recv_enum { return format!("{}.{}", types.enums[eid.0 as usize].name, self.name); }
        self.name.clone()
    }

    pub fn effective_effects(&self) -> Effects {
        if self.is_private {
            self.inferred_effects
        } else {
            self.declared_effects.union(self.inferred_effects)
        }
    }
}

pub type FnBody = (FnId, usize, Vec<ExprId>, Vec<ExprId>, Vec<StmtId>);

pub struct Checked {
    pub(crate) library_mode: bool,
    pub program: Program,
    pub types: TypeArena,
    pub fns: Vec<FnSig>,
    pub fn_bodies: Vec<FnBody>,
    pub globals: Vec<GlobalInfo>,
    pub globals_size: u32,
    pub externs: Vec<ExternInfo>,
    pub consts: HashMap<(usize, String), (TyId, u64, bool)>, // (ty, raw_u64_or_f64_bits, is_private)
    pub const_strs: Vec<Vec<u8>>,
    pub const_arrays: Vec<ConstArrayInfo>,
    pub err_aliases: HashMap<(usize, String), ErrSet>,
    pub mod_names: HashMap<String, usize>,
    /// Per-module import alias table: `(module_idx, alias) -> target_module_idx`.
    exports: reexport::Exports,
    pub mod_aliases: HashMap<(usize, String), usize>,
    pub expr_ty: HashMap<ExprId, TyId>,
    pub expr_err: HashMap<ExprId, ErrSet>,
    pub expr_res: HashMap<ExprId, ExprRes>,
    fn_values: locals::FnValues,
    erased_bounds: Vec<erased::Bound>,
    pub call_arg_order: HashMap<ExprId, Vec<usize>>,
    /// Per-statement resolved variable type (for `DeclVar`, `ForRange`, `ForIter`, `If`, `While`, `UseBind`).
    pub stmt_var_ty: HashMap<StmtId, TyId>,
    pub(crate) drops: destruction::Destructors,
    pub(crate) thread_substs: fx::FxMap<FnId, fx::FxMap<String, TyId>>,
    pub stmt_close: HashMap<StmtId, FnId>,
    /// Resolved `With` statement unique local key and struct ID.
    pub stmt_with_key: HashMap<StmtId, (String, StructId)>,
    /// Deterministic vtable list: `(iface_id, struct_id, method_fn_ids)` (populated in `init_fn`).
    pub vtables: Vec<(IfaceId, StructId, Vec<FnId>)>,
    /// Expressions coerced/cast from `*S` to an `iface` fat value -> index into `vtables`.
    pub expr_iface_box: HashMap<ExprId, u32>,
    /// Docs map keyed by `(module_idx, decl_name)`.
    pub docs: HashMap<(usize, String), String>,
    pub(crate) erased_generated: fx::FxSet<FnId>,
    pub(crate) legacy_safety_runs: u32,
}

impl Checked {
    pub fn ty_of(&self, id: ExprId) -> TyId {
        self.expr_ty.get(&id).copied().unwrap_or(self.types.error)
    }

    pub fn lookup_module(&self, from_mod: usize, name: &str) -> Option<usize> {
        self.mod_aliases
            .get(&(from_mod, name.to_string()))
            .or_else(|| self.mod_names.get(name))
            .copied()
    }

    pub fn vec_buf_elem(&self, id: TyId) -> Option<(StructId, bool, TyId)> {
        vec_buf_elem_with(&self.types, id, |mi| &self.program.modules[mi].name, |mi| self.program.modules[mi].is_std)
    }

    pub fn is_str_buf_ty(&self, id: TyId) -> bool {
        self.vec_buf_elem(id).is_some_and(|(sid, _, elem)| {
            let si = &self.types.structs[sid.0 as usize];
            elem == self.types.u8_ && si.name == "Buf" && self.program.modules[si.module].is_std
        })
    }

    pub fn is_byte_cmp_ty(&self, id: TyId) -> bool {
        (self.types.is_slice_like(id) && self.types.elem_ty(id) == Some(self.types.u8_)) || self.is_str_buf_ty(id)
    }

    pub fn lookup_imported_const(&self, from_mod: usize, name: &str) -> Option<u64> {
        self.lookup_imported_const_entry(from_mod, name).map(|(_, v)| v)
    }

    pub fn lookup_imported_const_entry(&self, from_mod: usize, name: &str) -> Option<(TyId, u64)> {
        if name.starts_with('_') { return None; }
        let mut sel = None;
        for imp in &self.program.modules[from_mod].imports {
            let ImportItems::List(items) = &imp.items else { continue };
            if !items.iter().any(|(n, _)| n == name) { continue; }
            let Some(tmi) = imp.target else { continue };
            let tmi = self.exports.owner(tmi, name);
            if self.program.modules[tmi].hides(&self.program.modules[from_mod], name) { continue; }
            if let Some(&(ct, v, _)) = self.consts.get(&(tmi, name.to_string())) {
                if sel.is_some_and(|(pm, _, _)| pm != tmi) { return None; }
                sel = Some((tmi, ct, v));
            }
        }
        if let Some((_, ct, v)) = sel { return Some((ct, v)); }
        let mut glob = None;
        for imp in &self.program.modules[from_mod].imports {
            if imp.items != ImportItems::All { continue; }
            let Some(tmi) = imp.target else { continue };
            let tmi = self.exports.owner(tmi, name);
            if tmi == from_mod { continue; }
            if self.program.modules[tmi].hides(&self.program.modules[from_mod], name) { continue; }
            if let Some(&(ct, v, _)) = self.consts.get(&(tmi, name.to_string())) {
                if glob.is_some_and(|(pm, _, _)| pm != tmi) { return None; }
                glob = Some((tmi, ct, v));
            }
        }
        glob.map(|(_, ct, v)| (ct, v))
    }
}

pub fn vec_buf_elem_with<'a>(
    types: &TypeArena,
    id: TyId,
    mod_name: impl FnOnce(usize) -> &'a str,
    is_std: impl FnOnce(usize) -> bool,
) -> Option<(StructId, bool, TyId)> {
    let (sid, is_ptr) = types.struct_id_of(id)?;
    let elem = vec_buf_record(types, sid, mod_name, is_std)?;
    Some((sid, is_ptr, elem))
}

fn vec_buf_record<'a>(
    types: &TypeArena,
    sid: StructId,
    mod_name: impl FnOnce(usize) -> &'a str,
    is_std: impl FnOnce(usize) -> bool,
) -> Option<TyId> {
    let si = &types.structs[sid.0 as usize];
    if si.fields.len() < 2 || si.fields[0].name != "ptr" || si.fields[1].name != "len" || !is_std(si.module) {
        return None;
    }
    let mn = mod_name(si.module);
    if matches!(mn, "vec" | "std_vec" | "std/vec")
        && let Some((_, orig, args)) = &si.generic_origin
        && orig == "Vec"
        && args.len() == 1
    {
        return Some(args[0]);
    }
    if matches!(mn, "str" | "std_str" | "std/str") && si.name == "Buf" {
        return Some(types.u8_);
    }
    None
}

pub use collect::{check, check_with_opts};
pub(crate) use reflect::is_any_type_prop;
pub use sigs::SigsOpts;
