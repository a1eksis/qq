//! Adapter from interprocedural summaries to standalone validation facts.
use super::{collect::Checker, safety_sum::SafetySummaries, validate_const::{ConstFacts, ConstFnFacts}, *};

pub(super) struct ValidationFacts {
    pub constants: ConstFacts,
    pub move_types: Vec<bool>,
}

impl ValidationFacts {
    pub fn is_move(&self, ty: TyId) -> bool { self.move_types.get(ty.0 as usize).copied().unwrap_or(false) }
}

pub(super) fn from_legacy(checker: &Checker<'_>, sum: &SafetySummaries) -> ValidationFacts {
    let fns = (0..checker.fns.len()).map(|i| ConstFnFacts {
        returns: sum.fn_ret_borrows[i] | sum.fn_ret_arena[i],
        writes: sum.fn_mutates_param[i] | sum.fn_closes_arg[i] | sum.fn_stores_global[i],
        exports: sum.fn_stores_arg[i].iter().fold(0, |mask, row| mask | row),
        receiver_export: sum.fn_stores_arg[i].iter().skip(1).any(|row| row & 1 != 0),
    }).collect();
    let move_types = (0..checker.types.tys.len()).map(|i| sum.is_move_ty(&checker.types, TyId(i as u32))).collect();
    ValidationFacts { constants: ConstFacts { fns }, move_types }
}
