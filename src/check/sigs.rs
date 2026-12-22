use super::*;
use crate::span::json_esc;

#[derive(Debug, Clone, Default)]
pub struct SigsOpts { pub only_modules: Option<Vec<usize>>, pub only_pub: bool, pub layout: bool, pub lines: bool }

impl Checked {
    pub fn format_sigs(&self) -> String { self.format_sigs_opts(&SigsOpts::default(), None) }

    pub fn format_sigs_opts(&self, opts: &SigsOpts, sm: Option<&SourceMap>) -> String {
        let mut out = String::new();
        for (mi, m) in self.program.modules.iter().enumerate() {
            if !show_mod(opts, mi) { continue; }
            out.push_str(&format!("{}.qq\n", m.name));
            for d in &m.decls {
                if let Some(line) = self.fmt_decl_sig(mi, d, opts, sm) {
                    push_line_prefix(&mut out, opts, sm, decl_span(d)); out.push_str(&line); out.push('\n');
                }
            }
            for f in &self.fns {
                if self.show_fn(mi, f, opts) {
                    push_line_prefix(&mut out, opts, sm, f.span);
                    out.push_str(&self.fmt_fn_sig(f, sm, f.effective_effects()));
                    out.push('\n');
                }
            }
            for d in &m.decls {
                if let Decl::Fn(fd) = d && self.show_generic_fn(mi, fd, opts) {
                    push_line_prefix(&mut out, opts, sm, fd.span);
                    out.push_str(&fmt_generic_fn(fd, &self.program.arena, sm, opts.layout)); out.push('\n');
                }
            }
        }
        out
    }

    pub fn format_sigs_json(&self) -> String { self.format_sigs_json_opts(&SigsOpts::default()) }

    pub fn format_sigs_json_opts(&self, opts: &SigsOpts) -> String {
        let mut out = String::from("{\"modules\":[");
        let default = |id| super::defaults::fmt_default_expr(&self.program.arena, id, None);
        let mut first_mod = true;
        for (mi, m) in self.program.modules.iter().enumerate() {
            if !show_mod(opts, mi) { continue; }
            if !first_mod { out.push(','); }
            first_mod = false;
            let (mut consts, mut globals, mut aliases, mut enums, mut structs, mut ifaces, mut externs, mut fns) =
                (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
            for d in &m.decls {
                if !d.has_public_name() { continue; }
                match d {
                    Decl::Const { name, .. } => {
                        if let Some(&(ty, val, _)) = self.consts.get(&(mi, name.clone())) {
                            consts.push(self.json_item(mi, name, &format!("{},{}", json_kv("ty", &self.types.display(ty)), json_kv("val", &self.fmt_const_val(ty, val)))));
                        } else if let Some(ca) = self.const_arrays.iter().find(|c| c.module == mi && c.name == *name) {
                            consts.push(self.json_item(mi, name, &json_kv("ty", &self.types.display(ca.ty))));
                        }
                    }
                    Decl::Global { name, .. } => {
                        if let Some(g) = self.globals.iter().find(|g| g.module == mi && g.name == *name) {
                            globals.push(self.json_item(mi, name, &json_kv("ty", &self.result_label(g.ty))));
                        }
                    }
                    Decl::ErrAlias { name, .. } => {
                        if let Some(set) = self.err_aliases.get(&(mi, name.clone())) {
                            aliases.push(self.json_item(mi, name, &format!("\"tags\":{}", json_str_arr(set.iter().map(String::as_str)))));
                        }
                    }
                    Decl::Enum { name, type_params, variants, .. } => {
                        let vs = json_str_arr(variants.iter().map(|v| v.name.as_str()));
                        let mut parts = Vec::new();
                        if type_params.is_empty() {
                            let Some(ei) = self.types.enums.iter().find(|e| e.module == mi && e.name == *name) else { continue };
                            if ei.is_tagged { parts.push("\"tagged\":true".to_string()); }
                            if opts.layout { parts.push(format!("\"size\":{},\"align\":{}", ei.layout.size, ei.layout.align)); }
                        } else {
                            parts.push(format!("\"type_params\":{}", json_str_arr(type_params.iter().map(String::as_str))));
                        }
                        if !variants.is_empty() { parts.push(format!("\"variants\":{vs}")); }
                        let payloads: Vec<_> = variants.iter().filter(|v| !v.fields.is_empty()).map(|v| {
                            format!("{{{},\"fields\":[{}]}}", json_kv("name", &v.name), json_fields(&self.program.arena, &v.fields).join(","))
                        }).collect();
                        if !payloads.is_empty() { parts.push(format!("\"payloads\":[{}]", payloads.join(","))); }
                        enums.push(self.json_item(mi, name, &parts.join(",")));
                    }
                    Decl::Struct { name, type_params, packed, fields, .. } => {
                        let mut parts = Vec::new();
                        if *packed { parts.push("\"packed\":true".to_string()); }
                        let fs: Vec<_> = if type_params.is_empty() {
                            let Some(si) = self.types.structs.iter().find(|s| s.module == mi && s.name == *name) else { continue };
                            if opts.layout { parts.push(format!("\"size\":{},\"align\":{}", si.layout.size, si.layout.align)); }
                            si.fields.iter().filter(|f| show_member(opts, &f.name)).map(|f| {
                                if opts.layout { format!("{{{},\"offset\":{},{}}}", json_kv("name", &f.name), f.offset, json_kv("ty", &self.types.display(f.ty))) }
                                else { json_param(&f.name, &self.types.display(f.ty), false, None) }
                            }).collect()
                        } else {
                            parts.push(format!("\"type_params\":{}", json_str_arr(type_params.iter().map(String::as_str))));
                            json_fields(&self.program.arena, fields.iter().filter(|f| show_member(opts, &f.name)))
                        };
                        if !fs.is_empty() { parts.push(format!("\"fields\":[{}]", fs.join(","))); }
                        structs.push(self.json_item(mi, name, &parts.join(",")));
                    }
                    Decl::Iface { name, .. } => {
                        if let Some(ii) = self.types.ifaces.iter().find(|i| i.module == mi && i.name == *name) {
                            let ms: Vec<_> = ii.methods.iter().map(|im| {
                                let ps: Vec<_> = im.params.iter().map(|(n, t)| json_param(n, &self.types.display(*t), false, None)).collect();
                                let mut mp = vec![json_kv("name", &im.name)];
                                push_fn_tail(&mut mp, &ps, &self.types.display(im.ret), [], im.effects.names(), (false, false));
                                format!("{{{}}}", mp.join(","))
                            }).collect();
                            let extra = if ms.is_empty() { String::new() } else { format!("\"methods\":[{}]", ms.join(",")) };
                            ifaces.push(self.json_item(mi, name, &extra));
                        }
                    }
                    Decl::ExternFn { name, .. } => {
                        if let Some(ex) = self.externs.iter().find(|e| e.module == mi && e.name == *name) {
                            let ps: Vec<_> = ex.params.iter().map(|(n, t)| json_param(n, &self.types.display(*t), false, None)).collect();
                            let mut ep = vec![json_kv("link_name", &ex.link_name)];
                            push_fn_tail(&mut ep, &ps, &self.types.display(ex.ret), [], ex.effects.names(), (false, false));
                            externs.push(self.json_item(mi, name, &ep.join(",")));
                        }
                    }
                    Decl::Fn(fd) if self.show_generic_fn(mi, fd, opts) => {
                        let tps = self.receiver_params(mi, fd).iter().chain(&fd.type_params).map(String::as_str);
                        let ps: Vec<_> = fd.params.iter().map(|p| {
                            json_param(&p.name, &fmt_type_expr(&self.program.arena, &p.ty), p.use_fields, p.default.map(default))
                        }).collect();
                        let mut fp = vec![format!("\"type_params\":{}", json_str_arr(tps))];
                        let ret = fd.ret.as_ref().map_or_else(|| "void".into(), |t| fmt_type_expr(&self.program.arena, t));
                        let errs = fd.err_set.iter().flat_map(|es| es.add.iter().map(String::as_str));
                        push_fn_tail(&mut fp, &ps, &ret, errs, fd.effects.iter().map(String::as_str), super::safety_util::stmts_trust_kind(&self.program.arena, &fd.body));
                        let name = fd.recv.as_ref().map_or_else(|| fd.name.clone(), |r| format!("{r}.{}", fd.name));
                        fns.push((fd.span.start, self.json_item(mi, &name, &fp.join(","))));
                    }
                    _ => {}
                }
            }
            for f in &self.fns {
                if !self.show_fn(mi, f, opts) { continue; }
                let ps: Vec<_> = f.params.iter().enumerate().map(|(i, (n, t, uf))| {
                    json_param(n, &self.types.display(*t), *uf, f.default_of(i).map(default))
                }).collect();
                let mut fp = Vec::new();
                let eff = f.effective_effects();
                push_fn_tail(&mut fp, &ps, &self.result_label(f.ret), f.errs.iter().map(String::as_str), eff.names(), (f.has_trust, f.has_arena_trust));
                fns.push((f.span.start, self.json_item(mi, &f.display_name(&self.types), &fp.join(","))));
            }
            fns.sort_by_key(|(offset, _)| *offset);
            let fns = fns.into_iter().map(|(_, f)| f).collect();
            out.push_str(&format!("{{{}", json_kv("name", &m.name)));
            for (k, v) in [("consts", consts), ("globals", globals), ("err_aliases", aliases), ("enums", enums), ("structs", structs), ("ifaces", ifaces), ("externs", externs), ("fns", fns)] {
                if !v.is_empty() { out.push_str(&format!(",\"{k}\":[{}]", v.join(","))); }
            }
            out.push('}');
        }
        out.push_str("]}\n");
        out
    }

    fn json_item(&self, mi: usize, name: &str, extra: &str) -> String {
        let doc = self.docs.get(&(mi, name.to_string())).map(|d| format!(",{}", json_kv("doc", d.trim()))).unwrap_or_default();
        let nm = json_kv("name", name);
        if extra.is_empty() { format!("{{{nm}{doc}}}") } else { format!("{{{nm},{extra}{doc}}}") }
    }

    fn show_fn(&self, mi: usize, f: &FnSig, opts: &SigsOpts) -> bool {
        f.module == mi && !f.is_test && !f.is_private && !f.name.contains('$')
            && f.recv.is_none_or(|sid| {
                let name = &self.types.structs[sid.0 as usize].name;
                !name.contains('$') && show_member(opts, name)
            })
    }

    fn receiver_params<'a>(&'a self, mi: usize, fd: &'a FnDecl) -> &'a [String] {
        if !fd.recv_type_params.is_empty() { return &fd.recv_type_params; }
        let Some(recv) = &fd.recv else { return &[] };
        self.program.modules[mi].decls.iter().find_map(|d| match d {
            Decl::Struct { name, type_params, .. } | Decl::Enum { name, type_params, .. }
                if name == recv => Some(type_params.as_slice()),
            _ => None,
        }).unwrap_or_default()
    }

    fn show_generic_fn(&self, mi: usize, fd: &FnDecl, opts: &SigsOpts) -> bool {
        !fd.is_pkg && !fd.name.starts_with('_')
            && (!fd.type_params.is_empty() || !self.receiver_params(mi, fd).is_empty())
            && fd.recv.as_deref().is_none_or(|name| show_member(opts, name) && !self.program.modules[mi].pkg_item(name))
    }

    fn fmt_const_val(&self, ty: TyId, val: u64) -> String {
        if ty == self.types.str_ {
            let bytes = self.const_strs.get(val as usize).map_or(&[][..], Vec::as_slice);
            let utf8 = std::str::from_utf8(bytes).is_ok();
            let mut s = String::from("\"");
            for &b in bytes {
                match b {
                    b'\n' => s.push_str("\\n"), b'\r' => s.push_str("\\r"), b'\t' => s.push_str("\\t"),
                    b'\0' => s.push_str("\\0"), b'"' => s.push_str("\\\""), b'\\' => s.push_str("\\\\"),
                    0x20..=0x7e => s.push(b as char),
                    128..=255 if utf8 => {}
                    _ => s.push_str(&format!("\\x{b:02x}")),
                }
            }
            if utf8 && bytes.iter().any(|&b| b >= 128) {
                s.clear(); s.push('"');
                for ch in std::str::from_utf8(bytes).unwrap_or("").chars() {
                    match ch {
                        '\n' => s.push_str("\\n"), '\r' => s.push_str("\\r"), '\t' => s.push_str("\\t"),
                        '\0' => s.push_str("\\0"), '"' => s.push_str("\\\""), '\\' => s.push_str("\\\\"),
                        c if (c as u32) < 0x20 || c as u32 == 0x7f => s.push_str(&format!("\\x{:02x}", c as u32)),
                        c => s.push(c),
                    }
                }
            }
            s.push('"');
            return s;
        }
        if self.types.is_float(ty) { format!("{}", f64::from_bits(val)) }
        else if ty == self.types.bool_ { if val != 0 { "true" } else { "false" }.into() }
        else if self.types.is_signed(ty) { format!("{}", val as i64) }
        else { format!("{val}") }
    }

    fn fmt_decl_sig(&self, mi: usize, d: &Decl, opts: &SigsOpts, sm: Option<&SourceMap>) -> Option<String> {
        if !d.has_public_name() { return None; }
        match d {
            Decl::Const { name, .. } => {
                if let Some(&(ty, val, _)) = self.consts.get(&(mi, name.clone())) {
                    return Some(format!("const {name}:{}={}", self.types.display(ty), self.fmt_const_val(ty, val)));
                }
                let ca = self.const_arrays.iter().find(|c| c.module == mi && c.name == *name)?;
                Some(format!("const {name} {}", self.types.display(ca.ty)))
            }
            Decl::Global { name, .. } => {
                let g = self.globals.iter().find(|g| g.module == mi && g.name == *name)?;
                Some(format!("mut {name} {}", self.result_label(g.ty)))
            }
            Decl::ErrAlias { name, .. } => {
                let tags: Vec<&str> = self.err_aliases.get(&(mi, name.clone()))?.iter().map(String::as_str).collect();
                Some(format!("type {name}={}", tags.join("|")))
            }
            Decl::Enum { name, type_params, variants, .. } => {
                if !type_params.is_empty() {
                    let vs: Vec<_> = variants.iter().map(|v| fmt_ast_variant(&self.program.arena, v)).collect();
                    return Some(format!("enum {name}<{}>: {}", type_params.join(", "), vs.join(" ")));
                }
                let ei = self.types.enums.iter().find(|e| e.module == mi && e.name == *name && !e.name.contains('$'))?;
                let vs: Vec<_> = ei.variants.iter().map(|v| {
                    if v.fields.is_empty() { v.name.clone() } else {
                        let fs = fmt_names(v.fields.iter().map(|(n, t, _)| named(n, self.types.display(*t))), false, false);
                        format!("{}({})", v.name, fs)
                    }
                }).collect();
                Some(if ei.is_tagged && opts.layout { format!("enum {name}({}/{}): {}", ei.layout.size, ei.layout.align, vs.join(" ")) }
                    else { format!("enum {name}: {}", vs.join(" ")) })
            }
            Decl::Struct { name, type_params, packed, fields, .. } => {
                let pk = if *packed { "packed " } else { "" };
                if !type_params.is_empty() {
                    let fs = fmt_names(fields.iter().filter(|f| show_member(opts, &f.name))
                        .map(|f| named(&f.name, fmt_type_expr(&self.program.arena, &f.ty))), opts.layout, false);
                    return Some(format!("{pk}struct {name}<{}> {{{}}}", type_params.join(", "), fs));
                }
                let si = self.types.structs.iter().find(|s| s.module == mi && s.name == *name && !s.name.contains('$'))?;
                let fs = fmt_names(si.fields.iter().filter(|f| show_member(opts, &f.name)).map(|f| Named {
                    offset: opts.layout.then_some(f.offset), ..named(&f.name, self.types.display(f.ty))
                }), opts.layout, false);
                Some(if opts.layout { format!("{pk}struct {name}({}/{}) {{{}}}", si.layout.size, si.layout.align, fs) }
                    else { format!("{pk}struct {name} {{{}}}", fs) })
            }
            Decl::Iface { name, .. } => {
                let ii = self.types.ifaces.iter().find(|i| i.module == mi && i.name == *name)?;
                let ms: Vec<_> = ii.methods.iter().map(|im| {
                    let ps = fmt_names(im.params.iter().map(|(n, t)| named(n, self.types.display(*t))), false, true);
                    let mut s = if im.ret == self.types.void { format!("{}({})", im.name, ps) }
                        else { format!("{}({}) {}", im.name, ps, grouped_result(self.types.display(im.ret))) };
                    if !im.effects.is_empty() { s.push_str(&format!(" uses {}", im.effects.format())); }
                    s
                }).collect();
                Some(format!("iface {name} {{{}}}", ms.join(", ")))
            }
            Decl::ExternFn { name, .. } => {
                let ex = self.externs.iter().find(|e| e.module == mi && e.name == *name)?;
                let ps = fmt_names(ex.params.iter().map(|(n, t)| named(n, self.types.display(*t))), false, true);
                let mut line = if ex.link_name != ex.name { format!("extern \"{}\" {name}({})", ex.link_name, ps) }
                    else { format!("extern {name}({})", ps) };
                if ex.ret != self.types.void { line.push_str(&format!(" {}", grouped_result(self.types.display(ex.ret)))); }
                if !ex.effects.is_empty() { line.push_str(&format!(" uses {}", ex.effects.format())); }
                append_contracts(&mut line, &self.program.arena, &ex.reqs, &ex.ens, sm);
                Some(line)
            }
            _ => None,
        }
    }

    pub(super) fn fmt_fn_sig(&self, f: &FnSig, sm: Option<&SourceMap>, eff: Effects) -> String {
        let ps = fmt_names(f.params.iter().enumerate().map(|(i, (n, t, uf))| Named {
            use_fields: *uf, default: f.default_of(i).map(|d| super::defaults::fmt_default_expr(&self.program.arena, d, sm)),
            ..named(n, self.types.display(*t))
        }), false, true);
        let mut line = format!("{}({})", f.display_name(&self.types), ps);
        if f.ret != self.types.void { line.push(' '); line.push_str(&grouped_result(self.result_label(f.ret))); }
        if !f.errs.is_empty() {
            let tags: Vec<&str> = f.errs.iter().map(String::as_str).collect();
            line.push('!'); line.push_str(&tags.join("|"));
        } else if f.fallible { line.push('!'); }
        if !eff.is_empty() { line.push_str(&format!(" uses {}", eff.format())); }
        if f.has_trust { line.push_str(if f.has_arena_trust { " [trust arena]" } else { " [trust]" }); }
        if sm.is_some() && let Some((_, _, reqs, ens, _)) = self.fn_bodies.iter().find(|b| b.0 == f.id) {
            append_contracts(&mut line, &self.program.arena, reqs, ens, sm);
        }
        line
    }
}

fn show_mod(opts: &SigsOpts, mi: usize) -> bool { opts.only_modules.as_ref().is_none_or(|ms| ms.contains(&mi)) }
fn show_member(opts: &SigsOpts, name: &str) -> bool { !opts.only_pub || !name.starts_with('_') }
#[derive(Default)]
struct Named<'a> {
    name: &'a str,
    ty: String,
    offset: Option<u64>,
    use_fields: bool,
    default: Option<String>,
}

fn named(name: &str, ty: String) -> Named<'_> { Named { name, ty, ..Default::default() } }

// An untyped name inherits the next explicit type. Only a trailing uint can stand alone.
fn fmt_names<'a>(items: impl Iterator<Item = Named<'a>>, keep_uint: bool, params: bool) -> String {
    let mut out = String::new();
    let mut items = items.peekable();
    while let Some(p) = items.next() {
        // A bare effect name after a callback's `uses` extends its effect list.
        let keep = !p.use_fields && p.default.is_none() && Effects::from_name(p.name).is_some()
            && out.rsplit(' ').find(|w| Effects::from_name(w).is_none()) == Some("uses");
        if !out.is_empty() { out.push_str(", "); }
        if p.use_fields { out.push_str("use "); }
        out.push_str(p.name);
        if let Some(off) = p.offset { out.push_str(&format!("@{off}")); }
        let uint = matches!(&*p.ty, "uint" | "u64");
        let next = items.peek();
        let grouped = p.offset.is_none() && !p.use_fields && p.default.is_none()
            && next.is_some_and(|n| !n.use_fields && n.ty == p.ty && (uint || n.default.is_none()));
        if keep || !grouped && (keep_uint || !uint || (next.is_some() && p.default.is_none())) {
            let bracket = p.offset.is_none() && p.ty.starts_with('[') && (!params || !p.ty.starts_with("[]"));
            if bracket || params && p.name == "use" && !p.use_fields { out.push(':'); }
            out.push(' '); out.push_str(&p.ty);
        }
        if let Some(d) = p.default { out.push_str(" = "); out.push_str(&d); }
    }
    out
}

fn push_line_prefix(out: &mut String, opts: &SigsOpts, sm: Option<&SourceMap>, span: Span) {
    if opts.lines && let Some(sm) = sm && (span.file.0 as usize) < sm.files.len() {
        out.push_str(&format!("L{} ", sm.get(span.file).line_col(span.start).0));
    }
}

fn append_contracts(out: &mut String, arena: &Arena, reqs: &[ExprId], ens: &[ExprId], sm: Option<&SourceMap>) {
    let Some(sm) = sm else { return };
    for (kw, ids) in [("req", reqs), ("ens", ens)] {
        for &id in ids {
            let sp = arena.get_expr(id).1;
            let Some(f) = sm.files.get(sp.file.0 as usize) else { continue };
            let (mut s, mut e, b) = (sp.start as usize, (sp.end as usize).min(f.src.len()), f.src.as_bytes());
            while s > 0 && b[s - 1] == b'(' && f.src.get(s..e).is_some_and(|t| t.matches(')').count() > t.matches('(').count()) { s -= 1; }
            while e < b.len() && b[e] == b')' && f.src.get(s..e).is_some_and(|t| t.matches('(').count() > t.matches(')').count()) { e += 1; }
            if let Some(txt) = f.src.get(s..e) { out.push_str(&format!(" {kw} {}", txt.trim())); }
        }
    }
}

fn decl_span(d: &Decl) -> Span {
    match d {
        Decl::Const { span, .. } | Decl::Global { span, .. } | Decl::Struct { span, .. }
        | Decl::Enum { span, .. } | Decl::Iface { span, .. } | Decl::ErrAlias { span, .. }
        | Decl::ExternFn { span, .. } | Decl::Test { span, .. } => *span,
        Decl::Fn(f) => f.span,
    }
}

fn grouped_result(label: String) -> String {
    if label.contains("OwnedFn(") { format!("({label})") } else { label }
}
fn fmt_generic_fn(fd: &FnDecl, arena: &Arena, sm: Option<&SourceMap>, layout: bool) -> String {
    let mut head = String::new();
    if let Some(r) = &fd.recv {
        head.push_str(r);
        if !fd.recv_type_params.is_empty() { head.push_str(&format!("<{}>", fd.recv_type_params.join(", "))); }
        head.push('.');
    }
    head.push_str(&fd.name);
    if !fd.type_params.is_empty() { head.push_str(&format!("<{}>", fd.type_params.join(", "))); }
    let ps = fmt_names(fd.params.iter().map(|p| Named {
        use_fields: p.use_fields, default: p.default.map(|d| super::defaults::fmt_default_expr(arena, d, sm)),
        ..named(&p.name, fmt_type_expr(arena, &p.ty))
    }), layout, true);
    let mut line = format!("{head}({ps})");
    if let Some(ret) = &fd.ret { line.push(' '); line.push_str(&grouped_result(fmt_type_expr(arena, ret))); }
    if let Some(es) = &fd.err_set {
        line.push('!'); line.push_str(&es.add.join("|"));
        for s in &es.sub { line.push('-'); line.push_str(s); }
    } else if fd.fallible { line.push('!'); }
    if !fd.effects.is_empty() { line.push_str(&format!(" uses {}", fd.effects.join(" "))); }
    let (ht, ha) = super::safety_util::stmts_trust_kind(arena, &fd.body);
    if ht { line.push_str(if ha { " [trust arena]" } else { " [trust]" }); }
    append_contracts(&mut line, arena, &fd.reqs, &fd.ens, sm);
    line
}

fn fmt_ast_variant(arena: &Arena, v: &EnumVariant) -> String {
    if v.fields.is_empty() { return v.name.clone(); }
    let fs = fmt_names(v.fields.iter().map(|f| named(&f.name, fmt_type_expr(arena, &f.ty))), false, false);
    format!("{}({})", v.name, fs)
}

pub(super) fn fmt_type_expr(arena: &Arena, te: &TypeExpr) -> String {
    match te {
        TypeExpr::Void => "void".into(), TypeExpr::Named(n) => n.clone(), TypeExpr::Qual(m, n) => format!("{m}.{n}"),
        TypeExpr::Generic { module, name, args } => {
            let a = args.iter().map(|t| fmt_type_expr(arena, t)).collect::<Vec<_>>().join(", ");
            module.as_ref().map_or_else(|| format!("{name}<{a}>"), |m| format!("{m}.{name}<{a}>"))
        }
        TypeExpr::Ptr { is_const, inner } => format!("{}*{}", if *is_const { "const " } else { "" }, fmt_type_expr(arena, inner)),
        TypeExpr::Slice { is_const, inner } => format!("{}[]{}", if *is_const { "const " } else { "" }, fmt_type_expr(arena, inner)),
        TypeExpr::Array { inner, len } => {
            let mut base = &**inner; while let TypeExpr::Array { inner, .. } = base { base = inner; }
            let n = match len { ArrayLen::Lit(n) => n.to_string(), ArrayLen::Const(c) => c.clone(), ArrayLen::Prop(t, p) => format!("{t}.{p}"), ArrayLen::Expr(e) => super::defaults::fmt_const_expr_ast(arena, *e) };
            if matches!(base, TypeExpr::Named(_) | TypeExpr::Qual(..) | TypeExpr::Generic { .. }) { format!("{}[{n}]", fmt_type_expr(arena, inner)) }
            else { format!("[{n}]{}", fmt_type_expr(arena, inner)) }
        }
        TypeExpr::Opt(i) => format!("?{}", fmt_type_expr(arena, i)),
        TypeExpr::FnPtr { params, ret } => {
            let ps = params.iter().map(|t| fmt_type_expr(arena, t)).collect::<Vec<_>>().join(", ");
            ret.as_ref().map_or_else(|| format!("fn({ps})"), |r| format!("fn({ps}) {}", fmt_type_expr(arena, r)))
        }
        TypeExpr::Closure { params, ret, effects, owned } => {
            let ps = params.iter().map(|t| fmt_type_expr(arena, t)).collect::<Vec<_>>().join(", ");
            let kind = if *owned { "OwnedFn" } else { "Fn" };
            let mut s = ret.as_ref().map_or_else(|| format!("{kind}({ps})"), |r| format!("{kind}({ps}) {}", fmt_type_expr(arena, r)));
            if !effects.is_empty() { s.push_str(" uses "); s.push_str(&effects.join(" ")); }
            s
        }
        TypeExpr::Tuple(es) => format!("({})", es.iter().map(|t| fmt_type_expr(arena, t)).collect::<Vec<_>>().join(", ")),
    }
}

fn json_str_arr<'a>(items: impl IntoIterator<Item = &'a str>) -> String {
    format!("[{}]", items.into_iter().map(|s| format!("\"{}\"", json_esc(s))).collect::<Vec<_>>().join(","))
}

fn json_kv(k: &str, v: &str) -> String { format!("\"{k}\":\"{}\"", json_esc(v)) }
fn json_fields<'a>(arena: &Arena, fields: impl IntoIterator<Item = &'a FieldDecl>) -> Vec<String> {
    fields.into_iter().map(|f| json_param(&f.name, &fmt_type_expr(arena, &f.ty), false, None)).collect()
}

fn json_param(name: &str, ty: &str, uf: bool, default: Option<String>) -> String {
    let mut s = format!("{{{},{}", json_kv("name", name), json_kv("ty", ty));
    if uf { s.push_str(",\"use\":true"); }
    if let Some(v) = default {
        s.push(',');
        s.push_str(&json_kv("default", &v));
    }
    s.push('}');
    s
}
fn push_fn_tail<'a>(p: &mut Vec<String>, ps: &[String], ret: &str, errs: impl IntoIterator<Item = &'a str>, effs: impl IntoIterator<Item = &'a str>, trust: (bool, bool)) {
    if !ps.is_empty() { p.push(format!("\"params\":[{}]", ps.join(","))); }
    p.push(json_kv("ret", ret));
    for (k, v) in [("errs", errs.into_iter().collect::<Vec<_>>()), ("effects", effs.into_iter().collect())] {
        if !v.is_empty() { p.push(format!("\"{k}\":{}", json_str_arr(v))); }
    }
    if trust.0 { p.push(if trust.1 { "\"trust\":true,\"arena\":true" } else { "\"trust\":true" }.into()); }
}

pub(super) fn emit_insert(sm: &SourceMap, diags: &mut DiagBag, code: &'static str, span: Span, msg: String, at: u32, insert: &str) {
    if let Some(f) = sm.files.get(span.file.0 as usize) && at > span.start && at <= span.end {
        let line = f.line_number(at);
        diags.error_fix(code, span, msg, crate::span::Fix { line, at: at as usize, old: String::new(), new: insert.into() });
    } else { diags.error(code, span, msg); }
}

pub(super) fn emit_e112(sm: &SourceMap, diags: &mut DiagBag, expr: &Expr, span: Span, errs: &ErrSet, caught: bool) {
    let tags: Vec<&str> = errs.iter().map(String::as_str).collect();
    if caught {
        let what = if tags.is_empty() { "error".into() } else { format!("error(s) '{}'", tags.join("|")) };
        diags.error("E112", span, format!("unhandled {what}. Use 'catch' here. Adding '?' would bypass the outer handler"));
        return;
    }
    let msg = if errs.is_empty() {
        "unhandled fallible expression (use '?' or 'catch')".into()
    } else {
        format!("unhandled error(s) '{}': propagate with '?' or handle with 'catch'", tags.join("|"))
    };
    if matches!(expr, Expr::Call { .. }) && let Some(fix) = sm.files.get(span.file.0 as usize).and_then(|f| f.try_fix(span)) {
        diags.error_fix("E112", span, msg, fix);
    } else { diags.error("E112", span, msg); }
}
