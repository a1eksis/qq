use super::{Facts, Scfg, lower_fn};
use crate::check::Checked;
use crate::span::SourceMap;

#[derive(Clone, Debug, Default)]
pub(crate) struct Report {
    pub ok: bool,
    pub digest: u64,
    pub functions: u32,
    pub ops: u32,
    pub group_digest: [u64; 4],
    pub group_ops: [u32; 4],
    pub group_names: [String; 4],
}

fn group(name: &str) -> Option<usize> {
    match name {
        "prs" | "parser" => Some(0),
        "load" | "loader" => Some(1),
        "lsp" => Some(2),
        "mem" | "arena" => Some(3),
        _ => None,
    }
}

fn cfg_digest(cfg: &Scfg) -> u64 {
    let mut h = 2_166_136_261u64;
    for op in &cfg.ops {
        for value in [
            op.kind as u64,
            op.subkind as u64,
            op.span.file as u64,
            op.span.line as u64,
            op.span.col as u64,
            op.target as u64,
            op.target2 as u64,
        ] {
            h = (h ^ value).wrapping_mul(16_777_619);
        }
    }
    h
}

pub(crate) fn run(c: &Checked, sm: &SourceMap) -> Report {
    let facts = Facts::new(c);
    let full = c.program.modules.iter().any(|m| m.name == "lsp");
    let names = ["prs", "load", "lsp", "arena"];
    let mut report = Report {
        ok: true,
        digest: 2_166_136_261,
        group_names: names.map(str::to_owned),
        ..Report::default()
    };
    let mut seen = [false; 4];
    for (fid, _, _, _, body) in &c.fn_bodies {
        if body.is_empty() {
            continue;
        }
        let sig = &c.fns[fid.0 as usize];
        let module = &c.program.modules[sig.module];
        let grp = group(&module.name);
        if (full && grp.is_none()) || (!full && module.is_std) {
            continue;
        }
        let cfg = lower_fn(c, sm, &facts, sig, body);
        let replay = lower_fn(c, sm, &facts, sig, body);
        let same = !cfg.failed
            && !replay.failed
            && cfg_digest(&cfg) == cfg_digest(&replay)
            && cfg.blocks.len() == replay.blocks.len();
        if !same {
            report.ok = false;
            eprintln!("Safety CFG replay mismatch: {}.{}", module.name, sig.name);
            for (i, (a, b)) in cfg.ops.iter().zip(replay.ops.iter()).enumerate().take(8) {
                if a != b {
                    eprintln!("  op {i}: {:?} != {:?}", a, b);
                }
            }
        }
        if cfg.failed {
            report.ok = false;
        }
        report.functions += 1;
        report.ops += cfg.ops.len() as u32;
        if let Some(g) = grp
            && !seen[g]
        {
            let digest = cfg_digest(&cfg);
            report.group_digest[g] = digest;
            report.group_ops[g] = cfg.ops.len() as u32;
            report.digest = (report.digest ^ digest).wrapping_mul(16_777_619);
            report.digest = (report.digest ^ cfg.ops.len() as u64).wrapping_mul(16_777_619);
            report.digest = (report.digest ^ cfg.blocks.len() as u64).wrapping_mul(16_777_619);
            seen[g] = true;
        }
    }
    report.ok &= report.functions > 0;
    report
}

impl Report {
    pub(crate) fn json(&self) -> String {
        use std::fmt::Write;
        let mut out = String::from("{\"ok\":");
        out.push_str(if self.ok { "true" } else { "false" });
        out.push_str(",\"replay_ok\":");
        out.push_str(if self.ok { "true" } else { "false" });
        let _ = write!(
            out,
            ",\"digest\":\"{:016x}\",\"functions\":{},\"ops\":{}",
            self.digest, self.functions, self.ops
        );
        out.push_str(",\"groups\":[");
        for i in 0..self.group_digest.len() {
            if i > 0 {
                out.push(',');
            }
            let _ = write!(
                out,
                "{{\"name\":\"{}\",\"digest\":\"{:016x}\",\"ops\":{}}}",
                self.group_names[i], self.group_digest[i], self.group_ops[i]
            );
        }
        out.push_str("]}");
        out
    }
}
