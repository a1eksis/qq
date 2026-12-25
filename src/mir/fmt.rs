use crate::mir::{
    Inst, MirProgram, TRAP_ASSERT, TRAP_BOUNDS, TRAP_DIV0, TRAP_ENS, TRAP_INV, TRAP_OOM, TRAP_REQ,
    TRAP_UNHANDLED_ERR, TRAP_USER, Term,
};
use std::fmt::Write;

impl MirProgram {
    pub fn dump(&self) -> String {
        let mut s = String::new();
        let _ = writeln!(
            s,
            "; rodata: {} bytes, globals: {} bytes, fns: {}, externs: {}",
            self.rodata.len(),
            self.globals_size,
            self.fns.len(),
            self.externs.len()
        );
        for f in &self.fns {
            let ps: Vec<String> = f.params.iter().map(|p| format!("r{}", p.0)).collect();
            let ret = match (f.returns_val, f.fallible) {
                (true, true) => " -> (u64, err)",
                (true, false) => " -> u64",
                (false, true) => " -> (void, err)",
                (false, false) => "",
            };
            let _ = writeln!(
                s,
                "fn f{}_{}({}){ret} [locals={}, frame={}] {{",
                f.id.0,
                sanitize_name(&f.name),
                ps.join(", "),
                f.locals,
                f.frame_size
            );
            for bb in &f.blocks {
                let _ = writeln!(s, " bb{}:", bb.id.0);
                for inst in &bb.insts {
                    let _ = writeln!(s, "  {}", fmt_inst(inst));
                }
                let _ = writeln!(s, "  {}", fmt_term(&bb.term));
            }
            s.push_str("}\n");
        }
        s
    }
}

pub fn sanitize_name(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect()
}

fn fmt_args(args: &[crate::mir::Local]) -> String {
    args.iter().map(|x| format!("r{}", x.0)).collect::<Vec<_>>().join(", ")
}

fn fmt_inst(i: &Inst) -> String {
    match i {
        Inst::Const(d, v) => format!("r{} = const {v}", d.0),
        Inst::Copy(d, a) => format!("r{} = copy r{}", d.0, a.0),
        Inst::GlobalAddr(d, o) => format!("r{} = ro +{o}", d.0),
        Inst::GlobalDataAddr(d, o) => format!("r{} = glob +{o}", d.0),
        Inst::StackAddr(d, o) => format!("r{} = stack +{o}", d.0),
        Inst::FnAddr(d, f) => format!("r{} = fnaddr f{}", d.0, f.0),
        Inst::Bin { dst, op, a, b } => format!("r{} = {op:?} r{}, r{}", dst.0, a.0, b.0),
        Inst::Un { dst, op, a } => format!("r{} = {op:?} r{}", dst.0, a.0),
        Inst::Load { dst, addr, bytes, volatile } => {
            let v = if *volatile { ".vol" } else { "" };
            format!("r{} = load{bytes}{v} [r{}]", dst.0, addr.0)
        }
        Inst::Store { addr, val, bytes, volatile } => {
            let v = if *volatile { ".vol" } else { "" };
            format!("store{bytes}{v} [r{}], r{}", addr.0, val.0)
        }
        Inst::MemCopy { dst, src, len } => format!("memcpy r{}, r{}, r{}", dst.0, src.0, len.0),
        Inst::MemZero { dst, len } => format!("memzero r{}, r{}", dst.0, len.0),
        Inst::Call { dst, err, func, args } => {
            let lhs = match (dst, err) {
                (Some(d), Some(e)) => format!("(r{}, r{}) = ", d.0, e.0),
                (Some(d), None) => format!("r{} = ", d.0),
                (None, Some(e)) => format!("(_, r{}) = ", e.0),
                (None, None) => String::new(),
            };
            format!("{lhs}call f{}({})", func.0, fmt_args(args))
        }
        Inst::CallIndirect { dst, callee, args, .. } => {
            let lhs = dst.map_or(String::new(), |d| format!("r{} = ", d.0));
            format!("{lhs}call_ind r{}({})", callee.0, fmt_args(args))
        }
        Inst::ExternCall { dst, func, args } => {
            let lhs = dst.map_or(String::new(), |d| format!("r{} = ", d.0));
            format!("{lhs}extern e{}({})", func.0, fmt_args(args))
        }
        Inst::Runtime { dst, func, args } => {
            let lhs = dst.map_or(String::new(), |d| format!("r{} = ", d.0));
            format!("{lhs}rt.{func:?}({})", fmt_args(args))
        }
        Inst::Site { file, line, .. } => format!("site {}:{line}", file.0),
        Inst::Trap { code } => match *code {
            TRAP_ASSERT => "trap assert".into(),
            TRAP_REQ => "trap req".into(),
            TRAP_ENS => "trap ens".into(),
            TRAP_USER => "trap user".into(),
            TRAP_BOUNDS => "trap bounds".into(),
            TRAP_INV => "trap inv".into(),
            TRAP_DIV0 => "trap div0".into(),
            TRAP_UNHANDLED_ERR => "trap unhandled_err".into(),
            TRAP_OOM => "trap oom".into(),
            c => format!("trap {c}"),
        },
    }
}

fn fmt_term(t: &Term) -> String {
    match t {
        Term::Jump(b) => format!("jmp bb{}", b.0),
        Term::Branch { cond, then_bb, else_bb } => {
            format!("br r{}, bb{}, bb{}", cond.0, then_bb.0, else_bb.0)
        }
        Term::Return { val, err } => match (val, err) {
            (Some(v), Some(e)) => format!("ret r{}, err r{}", v.0, e.0),
            (Some(v), None) => format!("ret r{}", v.0),
            (None, Some(e)) => format!("ret void, err r{}", e.0),
            (None, None) => "ret".into(),
        },
        Term::Unreachable => "unreachable".into(),
    }
}
