use super::super::safety_state::{SCtx, State, VarId};
use crate::span::EffectOrigin;

pub(super) fn close_site(sc: &SCtx, st: &State, owner: VarId) -> Option<EffectOrigin> {
    let mut closed = st.closed_paths.iter().filter(|((root, _), _)| *root == owner);
    let ((_, path), entry) = closed.next()?;
    if entry.maybe || closed.next().is_some() { return None; }
    let field = path.strip_prefix('.')?;
    if field.is_empty() || field.contains(['.', '[', ']']) { return None; }
    let name = sc.name_of(owner);
    Some(EffectOrigin {
        span: entry.site?,
        reason: format!("This call closes '{name}{path}'. Leave it live for cleanup of '{name}'."),
        chain: Vec::new(),
    })
}
