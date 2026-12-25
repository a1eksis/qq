//! Keep the runtime identical across both C11 generators.
pub(super) fn emit(s: &mut String) {
    let source = include_str!("../../../selfhost/src/cgen_reactor.qq");
    let (_, raw) = source.split_once("r\"").expect("reactor C11 preamble");
    s.push_str(raw.strip_suffix("\")\n").expect("reactor C11 terminator"));
}
