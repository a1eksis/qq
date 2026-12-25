use super::Used;
use crate::mir::RuntimeFn;

pub(super) fn emit_runtime_helpers(s: &mut String, u: &Used, library: bool) {
    use RuntimeFn::*;
    if !u.any(&[SignalInstall, SignalTake]) {
        return;
    }
    if library {
        if u.has(SignalInstall) {
            s.push_str("static uint64_t qq_signal_install(void) { return 0; }\n");
        }
        if u.has(SignalTake) {
            s.push_str("static uint64_t qq_signal_take(void) { return 0; }\n");
        }
        return;
    }
    if !u.has(SignalInstall) {
        if u.has(SignalTake) {
            s.push_str("static uint64_t qq_signal_take(void) { return 0; }\n");
        }
        return;
    }
    if u.has(SignalTake) {
        s.push_str("#define QQ_SIGNAL_TAKE_USED 1\n");
    }
    if u.has(TcpAccept) {
        s.push_str("#define QQ_SIGNAL_ACCEPT 1\n");
    }
    if u.any(&[TcpAccept, PollFds, Reactor]) {
        s.push_str("#define QQ_SIGNAL_WAKE 1\n");
    }
    s.push_str(include_str!("signal_runtime.c"));
}

pub(super) fn emit_accept_helper(s: &mut String) {
    s.push_str(include_str!("signal_accept.c"));
}

pub(super) fn emit_poll_helper(s: &mut String) {
    s.push_str(include_str!("signal_poll.c"));
}
