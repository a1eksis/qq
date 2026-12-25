//! Keep the runtime identical across both C11 generators.
pub(super) fn emit(s: &mut String) {
    s.push_str(super::embedded_runtime(include_str!("../../../selfhost/src/cgen_reactor.qq")));
}
