//! Debug sites keep the compared operands live through MIR optimization.
use super::{Inst, Local, MBinOp, TRAP_BOUNDS, Term, lower::Lowerer};
use crate::check::Checked;
use crate::span::{SourceMap, Span};
use std::path::Path;

#[derive(Clone, Copy, Debug)]
pub enum Bound { Index, Lo, Hi }

#[derive(Clone, Debug)]
pub(crate) struct Symbols {
    pub(crate) files: Vec<String>,
    pub(crate) functions: Vec<String>,
}

impl Symbols {
    pub(super) fn new(c: &Checked, sm: &SourceMap) -> Self {
        let mut files: Vec<_> = sm.files.iter().map(|f| {
            let name = Path::new(&f.name).file_name().and_then(|s| s.to_str()).unwrap_or("<unknown>");
            name.replace(char::is_control, "?")
        }).collect();
        for m in &c.program.modules {
            if m.is_std { files[m.file.0 as usize].insert_str(0, "std/"); }
        }
        let mut functions: Vec<_> = c.fns.iter().map(|f| f.display_name(&c.types)).collect();
        functions.push("<init>".into());
        Self { files, functions }
    }
}

impl Lowerer<'_> {
    // Nested calls and address computations temporarily replace the caller's source position.
    #[inline]
    pub(super) fn at<T>(&mut self, span: Span, lower: impl FnOnce(&mut Self) -> T) -> T {
        let saved = std::mem::replace(&mut self.span, span);
        let result = lower(self);
        self.span = saved;
        result
    }

    #[inline]
    pub(super) fn emit(&mut self, inst: Inst) {
        self.emit_at(inst, None);
    }

    fn emit_at(&mut self, inst: Inst, bounds: Option<(Bound, [Local; 2])>) {
        if self.terminated { return; }
        let out = &mut self.blocks[self.cur.0 as usize].insts;
        if let Some(sm) = self.sources && matches!(inst, Inst::Trap { .. } | Inst::Call { .. }
            | Inst::CallIndirect { .. } | Inst::ExternCall { .. } | Inst::Runtime { .. }) {
            let file = self.span.file;
            let line = sm.get(file).line_number(self.span.start);
            out.push(Inst::Site { file, line, bounds });
        }
        out.push(inst);
    }

    pub(super) fn emit_bounds(&mut self, kind: Bound, a: Local, b: Local) {
        let op = if matches!(kind, Bound::Index) { MBinOp::GeU } else { MBinOp::GtU };
        let failed = self.bin(op, a, b);
        self.emit_check(failed, true, TRAP_BOUNDS, Some((kind, [a, b])));
    }

    pub(super) fn emit_trap_if_zero(&mut self, cond: Local, code: u32) {
        self.emit_check(cond, false, code, None);
    }

    fn emit_check(&mut self, cond: Local, on_true: bool, code: u32, bounds: Option<(Bound, [Local; 2])>) {
        let (ok, fail) = (self.new_block(), self.new_block());
        if on_true { self.branch(cond, fail, ok); } else { self.branch(cond, ok, fail); }
        self.switch_to(fail);
        self.terminate_with_trap(code, bounds);
        self.switch_to(ok);
    }

    pub(super) fn terminate_with_trap(&mut self, code: u32, bounds: Option<(Bound, [Local; 2])>) {
        self.emit_at(Inst::Trap { code }, bounds);
        self.terminate(Term::Unreachable);
    }
}
