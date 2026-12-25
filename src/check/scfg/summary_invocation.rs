//! Callback argument flow through interprocedural invocation summaries.
use super::{Checked, Summary, boxed_iface_target, direct_call_id};
use crate::check::ExprRes;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct InvokeArg {
    pub callback_slot: u32,
    pub callback_path: u32,
    pub callback_arg: u32,
    pub source_slot: u32,
    pub source_path: u32,
}

pub fn call_invoke_args<'a>(c: &Checked, sum: &'a Summary, eid: u32) -> &'a [InvokeArg] {
    let fid = direct_call_id(c, eid).or_else(|| boxed_iface_target(c, eid).map(|f| f.0));
    fid.and_then(|fid| sum.invoke_args.get(fid as usize)).map_or(&[], Vec::as_slice)
}

pub fn shared_lock_scoped_call(c: &Checked, eid: u32) -> bool {
    let Some(fid) = direct_call_id(c, eid) else { return false };
    let Some(sig) = c.fns.get(fid as usize) else { return false };
    if !matches!(sig.name.split('$').next(), Some("with" | "with_mut")) { return false; }
    let Some(sid) = sig.recv else { return false };
    c.types.structs.get(sid.0 as usize).is_some_and(|record| {
        (record.name.split('$').next() == Some("SharedLock")
            || record.generic_origin.as_ref().is_some_and(|(_, name, _)| name == "SharedLock"))
            && super::super::super::safety_util::std_short_name(&c.program.modules, record.module) == Some("par")
    })
}

/// Return whether a known callback supplied to SharedLock::with returns from its
/// first argument. `None` means the callback value is indirect or otherwise
/// unavailable, so callers must retain their conservative fallback.
pub fn shared_lock_callback_returns_arg(c: &Checked, sum: &Summary, eid: u32) -> Option<bool> {
    let arg = super::super::args::actual_args(c, eid).enumerate()
        .find_map(|(i, arg)| (arg.param.unwrap_or(i) == 0).then_some(arg.expr))?;
    let (fid, input_bit) = match c.expr_res.get(&arg) {
        // Closure thunks have a hidden environment formal before visible inputs.
        Some(ExprRes::Closure { thunk, .. }) => (thunk.0, 4),
        Some(ExprRes::FnVal(fid) | ExprRes::Fn(fid)) => (fid.0, 2),
        _ => return None,
    };
    Some(sum.fns.get(fid as usize).is_some_and(|callback| callback.ret_b & input_bit != 0))
}
