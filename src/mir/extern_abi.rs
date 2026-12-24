//! Preserve aggregate layout at the boundary between word-based MIR and C.
use super::{ExternFn, ExternTy};
use crate::check::Checked;
use crate::types::{Layout, Ty, TyId, TypeArena};
use std::collections::HashMap;

#[derive(Debug, Clone)]
pub struct ExternRecord {
    pub fields: Vec<(ExternTy, Vec<u64>)>,
    pub packed: bool,
    pub layout: Layout,
}

#[derive(Default)]
struct Records {
    ids: HashMap<TyId, usize>,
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
            Ty::Ptr { is_const, .. } => Ptr { is_const },
            Ty::FnPtr { .. } => Int { bits: 64, signed: false },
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
            let packed = match *types.get(id) {
                Ty::Struct(sid) => {
                    let s = &types.structs[sid.0 as usize];
                    if let Some(f) = s.fields.get(fields.len()) {
                        let mut elem = f.ty;
                        let mut dims = Vec::new();
                        while let Ty::Array { inner, len } = *types.get(elem) {
                            dims.push(len);
                            elem = inner;
                        }
                        if let Some(ty) = self.known(types, elem) {
                            fields.push((ty, dims));
                            stack.push((id, fields));
                        } else {
                            stack.push((id, fields));
                            stack.push((elem, Vec::new()));
                        }
                        continue;
                    }
                    s.packed
                }
                Ty::Str | Ty::Bytes | Ty::Slice { .. } => {
                    let is_const = matches!(types.get(id), Ty::Str | Ty::Slice { is_const: true, .. });
                    fields.push((Ptr { is_const }, vec![]));
                    fields.push((Int { bits: 64, signed: false }, vec![]));
                    false
                }
                _ => return Err("unsupported type in C extern signature".into()),
            };
            let n = self.defs.len();
            self.defs.push(ExternRecord { fields, packed, layout: types.layout(id) });
            self.ids.insert(id, n);
        }
        Ok(Record(self.ids[&root]))
    }
}

pub(super) fn lower(c: &Checked) -> Result<(Vec<ExternFn>, Vec<ExternRecord>), String> {
    let mut records = Records::default();
    let mut externs = Vec::with_capacity(c.externs.len());
    for ex in &c.externs {
        externs.push(ExternFn {
            id: ex.id,
            link_name: ex.link_name.clone(),
            params: ex.params.iter().map(|p| records.ty(&c.types, p.1)).collect::<Result<_, _>>()?,
            ret: records.ty(&c.types, ex.ret)?,
        });
    }
    Ok((externs, records.defs))
}
