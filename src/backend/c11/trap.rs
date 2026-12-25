//! Portable C11 frame chain for debug traps. QQ_SHARED spans split translation units.
use crate::mir::{Bound, Local, Symbols};
use crate::span::FileId;
use crate::types::FnId;

pub(super) const RUNTIME: &str = r#"
#ifndef QQ_SHARED
#define QQ_SHARED static
#endif
typedef struct { const char *left, *op; uint64_t a, b; } qq_bounds;
typedef struct qq_frame {
    struct qq_frame *prev;
    const char *name, *site;
    const qq_bounds *bounds;
} qq_frame;
QQ_SHARED _Thread_local qq_frame *qq_top;
QQ_COLD static _Noreturn void qq_trap(uint32_t c) {
    const char *reason;
    switch (c) {
        case 1: reason="assert"; break;
        case 2: reason="req"; break;
        case 3: reason="ens"; break;
        case 5: reason="bounds"; break;
        case 6: reason="inv"; break;
        case 0x10: reason="div0"; break;
        case 0x11: reason="unhandled_err"; break;
        case 0x12: reason="oom"; break;
        case 0x22: reason="limit"; break;
        case 0x23: reason="call"; break;
        case 0xfd: reason="unreachable"; break;
        default: reason="trap"; break;
    }
    fflush(stdout);
    fprintf(stderr,"qq trap 0x%02x (%s)\n",(unsigned)c,reason);
    const qq_frame *f=qq_top;
    if (c==5 && f && f->bounds) {
        const qq_bounds *b=f->bounds;
        fprintf(stderr,"  %s %llu %s %llu\n",b->left,(unsigned long long)b->a,b->op,(unsigned long long)b->b);
    }
    for (unsigned n=0; f && n<64; ++n, f=f->prev)
        fprintf(stderr,"  in %s (%s)\n",f->name,f->site);
    if (f) fputs("  ... (stack truncated)\n",stderr);
    exit(1);
}
"#;

pub(super) fn enter(out: &mut String, symbols: &Symbols, fid: FnId) {
    out.push_str(" qq_frame qq_here={qq_top,");
    super::emit_c_bytes(out, symbols.functions[fid.0 as usize].as_bytes());
    out.push_str(",\"<unknown>\",0}; qq_top=&qq_here;\n");
}

pub(super) const LEAVE: &str = " qq_top=qq_here.prev;\n";

pub(super) fn mark(out: &mut String, symbols: &Symbols, file: FileId, line: usize,
                   bounds: Option<(Bound, [Local; 2])>, mut write: impl FnMut(&mut String, Local)) {
    out.push_str(" qq_here.site=");
    let name = &symbols.files[file.0 as usize];
    super::emit_c_bytes(out, format!("{name}:{line}").as_bytes());
    out.push_str(";\n");
    if let Some((kind, [a, b])) = bounds {
        let labels = match kind {
            Bound::Index => "\"index\",\">= len\",",
            Bound::Lo => "\"lo\",\"> hi\",",
            Bound::Hi => "\"hi\",\"> len\",",
        };
        out.push_str(" qq_here.bounds=&(const qq_bounds){");
        out.push_str(labels);
        write(out, a);
        out.push(',');
        write(out, b);
        out.push_str("};\n");
    }
}
