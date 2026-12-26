//! Preserve aggregate layout at the boundary between word-based MIR and C.
use super::{ExternFn, ExternTy};
use crate::check::{Checked, ExprRes};
use crate::types::{FnId, Layout, Ty, TyId, TypeArena};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone)]
pub struct ExternRecord {
    pub name: Option<String>,
    pub fields: Vec<(String, ExternTy, Vec<u64>)>,
    pub packed: bool,
    pub layout: Option<Layout>,
}

#[derive(Debug, Clone)]
pub struct ExternRecordPtr {
    pub record: usize,
    // Outermost pointer first. Each qualifier applies to its pointee.
    pub qualifiers: Vec<bool>,
}

#[derive(Debug, Clone)]
pub struct ExternSig {
    pub params: Vec<ExternTy>,
    pub ret: ExternTy,
}

#[derive(Debug, Default, Clone)]
pub struct Callbacks {
    pub sigs: Vec<ExternSig>,
    pub by_type: HashMap<TyId, usize>,
    pub by_fn: HashMap<FnId, usize>,
}

// A callback can enter through a record or pointer as well as a direct
// argument. Track each extern's signatures so an unused declaration has
// no effect on indirect calls or on the generated preamble.
fn callbacks(c: &Checked) -> (Vec<TyId>, Vec<Vec<TyId>>) {
    if c.externs.is_empty() { return (Vec::new(), Vec::new()); }
    let mut seen = vec![usize::MAX; c.types.tys.len()];
    let mut work = Vec::new();
    let mut result = Vec::new();
    let mut roots = vec![Vec::new(); c.externs.len()];
    for (i, ex) in c.externs.iter().enumerate() {
        work.push(ex.ret);
        work.extend(ex.params.iter().map(|p| p.1));
        while let Some(ty) = work.pop() {
            let prev = std::mem::replace(&mut seen[ty.0 as usize], i);
            if prev == i { continue; }
            match c.types.get(ty) {
                Ty::FnPtr { params, ret } => {
                    if prev == usize::MAX { result.push(ty); }
                    roots[i].push(ty);
                    work.push(*ret);
                    work.extend(params);
                }
                Ty::Ptr { inner, .. } | Ty::Array { inner, .. } | Ty::Slice { inner, .. } => work.push(*inner),
                Ty::Struct(id) => work.extend(c.types.structs[id.0 as usize].fields.iter().map(|f| f.ty)),
                _ => {}
            }
        }
    }
    // Nested pointer signatures are interned before their parents.
    result.sort_unstable_by_key(|t| t.0);
    (result, roots)
}

#[derive(Default)]
struct Records {
    ids: HashMap<TyId, usize>,
    callbacks: Callbacks,
    defs: Vec<ExternRecord>,
}

impl Records {
    fn known(&self, types: &TypeArena, id: TyId) -> Option<ExternTy> {
        use ExternTy::*;
        Some(match *types.get(id) {
            Ty::Void => Void,
            Ty::Bool => Bool,
            Ty::Int { bits, signed } => Int { bits, signed },
            Ty::Float { bits: 32 } => F32,
            Ty::Float { .. } => F64,
            Ty::Enum(_) if types.is_scalar(id) => Int { bits: 32, signed: false },
            Ty::Ptr { is_const, .. } => Ptr { is_const, source: Some(id) },
            Ty::FnPtr { .. } => Callback(self.callbacks.by_type[&id]),
            _ => Record(*self.ids.get(&id)?),
        })
    }

    // Emit children before parents. The checker has excluded by-value cycles.
    // Use an explicit stack so a deep chain need not fit on the host stack.
    fn ty(&mut self, types: &TypeArena, root: TyId) -> Result<ExternTy, String> {
        use ExternTy::*;
        if let Some(ty) = self.known(types, root) { return Ok(ty); }
        let mut stack = vec![(root, Vec::new())];
        while let Some((id, mut fields)) = stack.pop() {
            let (name, packed) = match *types.get(id) {
                Ty::Struct(sid) => {
                    let s = &types.structs[sid.0 as usize];
                    if s.opaque { return Err("opaque C record used by value".into()); }
                    if let Some(f) = s.fields.get(fields.len()) {
                        let mut elem = f.ty;
                        let mut dims = Vec::new();
                        while let Ty::Array { inner, len } = *types.get(elem) {
                            dims.push(len);
                            elem = inner;
                        }
                        if let Some(ty) = self.known(types, elem) {
                            fields.push((f.name.clone(), ty, dims));
                            stack.push((id, fields));
                        } else {
                            stack.push((id, fields));
                            stack.push((elem, Vec::new()));
                        }
                        continue;
                    }
                    (Some(s.name.clone()), s.packed)
                }
                Ty::Str | Ty::Bytes | Ty::Slice { .. } => {
                    let is_const = matches!(types.get(id), Ty::Str | Ty::Slice { is_const: true, .. });
                    fields.push(("ptr".into(), Ptr { is_const, source: None }, vec![]));
                    fields.push(("len".into(), Int { bits: 64, signed: false }, vec![]));
                    (None, false)
                }
                _ => return Err("unsupported type in C extern signature".into()),
            };
            let n = self.defs.len();
            self.defs.push(ExternRecord { name, fields, packed, layout: Some(types.layout(id)) });
            self.ids.insert(id, n);
        }
        Ok(Record(self.ids[&root]))
    }

    // The full set of by-value records is known only after lowering all signatures.
    fn record_pointers(&mut self, types: &TypeArena, externs: &[ExternFn]) -> HashMap<TyId, ExternRecordPtr> {
        if self.ids.is_empty() && !types.structs.iter().any(|s| s.opaque) { return HashMap::new(); }
        let signatures = externs.iter().flat_map(|ex| ex.params.iter().chain([&ex.ret]))
            .chain(self.callbacks.sigs.iter().flat_map(|sig| sig.params.iter().chain([&sig.ret])));
        let fields = self.defs.iter().flat_map(|record| record.fields.iter().map(|(_, ty, _)| ty));
        let mut visited = HashSet::new();
        let mut qualifiers = Vec::new();
        let mut opaque = Vec::new();
        let mut tags = HashMap::new();
        let pointers = signatures.chain(fields).filter_map(|&ty| {
            let ExternTy::Ptr { source: Some(source), .. } = ty else { return None };
            if !visited.insert(source) { return None; }
            let mut id = source;
            qualifiers.clear();
            while let Ty::Ptr { is_const, inner } = *types.get(id) {
                qualifiers.push(is_const);
                id = inner;
            }
            let Ty::Struct(sid) = *types.get(id) else { return None };
            let s = &types.structs[sid.0 as usize];
            let record = if s.opaque {
                *tags.entry(&s.name).or_insert_with(|| {
                    let index = self.defs.len() + opaque.len();
                    opaque.push(ExternRecord { name: Some(s.name.clone()), fields: Vec::new(), packed: false, layout: None });
                    index
                })
            } else {
                *self.ids.get(&id)?
            };
            Some((source, ExternRecordPtr { record, qualifiers: std::mem::take(&mut qualifiers) }))
        }).collect();
        self.defs.extend(opaque);
        pointers
    }
}

// Mutable and const slice parameters can share one callback slot. Preserve
// the exact nominal types of other parameters and of the result.
fn callback_key(types: &TypeArena, params: &[TyId], ret: TyId) -> (TyId, Vec<(TyId, bool)>) {
    let params = params.iter().map(|&p| match types.get(p) {
        Ty::Bytes => (types.u8_, true),
        Ty::Slice { inner, .. } => (*inner, true),
        _ => (p, false),
    }).collect();
    (ret, params)
}

impl Records {
    fn collect_callbacks(&mut self, c: &Checked, ids: Vec<TyId>) -> Result<(), String> {
        let types = &c.types;
        let mut slots = HashMap::new();
        let mut exposed = Vec::new();
        for id in ids {
            let Ty::FnPtr { params, ret } = types.get(id) else { unreachable!() };
            slots.entry(callback_key(types, params, *ret)).or_insert_with(|| {
                exposed.push((params, *ret));
                exposed.len() - 1
            });
        }
        if exposed.is_empty() { return Ok(()); }
        for (i, ty) in types.tys.iter().enumerate() {
            if let Ty::FnPtr { params, ret } = ty
                && let Some(&n) = slots.get(&callback_key(types, params, *ret))
            {
                self.callbacks.by_type.insert(TyId(i as u32), n);
            }
        }
        for (params, ret) in exposed {
            let params = params.iter().map(|&p| self.ty(types, p)).collect::<Result<_, _>>()?;
            let ret = self.ty(types, ret)?;
            self.callbacks.sigs.push(ExternSig { params, ret });
        }
        for (&id, res) in &c.expr_res {
            if let ExprRes::FnVal(f) = *res && let Some(&n) = self.callbacks.by_type.get(&c.ty_of(id)) {
                self.callbacks.by_fn.insert(f, n);
            }
        }
        Ok(())
    }
}

pub(super) struct Lowered {
    pub externs: Vec<ExternFn>,
    pub extern_records: Vec<ExternRecord>,
    pub extern_record_ptrs: HashMap<TyId, ExternRecordPtr>,
    pub callbacks: Callbacks,
}

pub(super) fn lower(c: &Checked) -> Result<Lowered, String> {
    let mut records = Records::default();
    let (ids, roots) = callbacks(c);
    records.collect_callbacks(c, ids)?;
    let mut externs = Vec::with_capacity(c.externs.len());
    for (ex, callbacks) in c.externs.iter().zip(roots) {
        externs.push(ExternFn {
            id: ex.id,
            callbacks: callbacks.into_iter().map(|id| records.callbacks.by_type[&id]).collect(),
            link_name: ex.link_name.clone(),
            params: ex.params.iter().map(|p| records.ty(&c.types, p.1)).collect::<Result<_, _>>()?,
            ret: records.ty(&c.types, ex.ret)?,
        });
    }
    Ok(Lowered {
        extern_record_ptrs: records.record_pointers(&c.types, &externs),
        externs,
        extern_records: records.defs,
        callbacks: records.callbacks,
    })
}
