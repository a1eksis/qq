use super::{SigsOpts, fmt_type_expr, show_mod};
use crate::ast::{Arena, Decl, FieldDecl, FnDecl, TypeExpr};
use crate::check::Checked;
use crate::span::json_esc;
use crate::types::ErrSet;
use std::collections::BTreeMap;

// Generic signatures keep alias names and the first declaration of each tag.
fn generic_errors(fd: &FnDecl) -> BTreeMap<&str, Option<&TypeExpr>> {
    let mut tags = BTreeMap::new();
    if let Some(es) = &fd.err_set {
        let mut payloads = es.payloads.iter().peekable();
        for (i, tag) in es.add.iter().enumerate() {
            let ty = payloads.next_if(|x| x.0 == i).map(|(_, te, _)| te);
            tags.entry(tag.as_str()).or_insert(ty);
        }
        for tag in &es.sub { tags.remove(tag.as_str()); }
    }
    if fd.fallible && tags.is_empty() { tags.insert("*", None); }
    tags
}

fn payloads<'a>(out: &mut Vec<String>, values: impl Iterator<Item = (&'a str, String)>) {
    let entries: Vec<_> = values.map(|(tag, ty)| json_kv(tag, &ty)).collect();
    if !entries.is_empty() { out.push(format!("\"err_payloads\":{{{}}}", entries.join(","))); }
}

impl Checked {
    fn error_types(&self, out: &mut Vec<String>, set: &ErrSet) {
        payloads(out, set.iter().filter_map(|t| Some((t.as_str(), self.types.display(set.payload(t)?)))));
    }

    pub fn format_sigs_json(&self) -> String { self.format_sigs_json_opts(&SigsOpts::default()) }

    pub fn format_sigs_json_opts(&self, opts: &SigsOpts) -> String {
        let mut out = String::from("{\"modules\":[");
        let default = |id| crate::check::defaults::fmt_default_expr(&self.program.arena, id, None);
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
                            let mut parts = vec![format!("\"tags\":{}", json_str_arr(set.iter().map(String::as_str)))];
                            self.error_types(&mut parts, set);
                            aliases.push(self.json_item(mi, name, &parts.join(",")));
                        }
                    }
                    Decl::Enum { name, type_params, variants, non_exhaustive, .. } => {
                        let vs = json_str_arr(variants.iter().map(|v| v.name.as_str()));
                        let mut parts = Vec::new();
                        if *non_exhaustive { parts.push("\"non_exhaustive\":true".to_string()); }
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
                            si.fields.iter().zip(fields).filter(|(_, d)| !opts.only_pub || d.is_public()).map(|(f, d)| {
                                json_field(d, &self.field_type(&d.ty, f.ty), opts.layout.then_some(f.offset))
                            }).collect()
                        } else {
                            parts.push(format!("\"type_params\":{}", json_str_arr(type_params.iter().map(String::as_str))));
                            json_fields(&self.program.arena, fields.iter().filter(|f| !opts.only_pub || f.is_public()))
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
                        let errs = generic_errors(fd);
                        push_fn_tail(&mut fp, &ps, &ret, errs.keys().copied(), fd.effects.iter().map(String::as_str), crate::check::safety_util::stmts_trust_kind(&self.program.arena, &fd.body));
                        payloads(&mut fp, errs.into_iter().filter_map(|(tag, ty)| Some((tag, fmt_type_expr(&self.program.arena, ty?)))));
                        let name = fd.recv.as_ref().map_or_else(|| fd.name.clone(), |r| format!("{r}.{}", fd.name));
                        fns.push((fd.span.start, self.json_item(mi, &name, &fp.join(","))));
                    }
                    _ => {}
                }
            }
            for f in &self.fns {
                if !self.show_fn(mi, f, opts) { continue; }
                let ps: Vec<_> = f.params.iter().enumerate().map(|(i, (n, t, uf))| {
                    json_param(super::FnSig::param_name(n), &self.types.display(*t), *uf, f.default_of(i).map(default))
                }).collect();
                let mut fp = Vec::new();
                let eff = f.effective_effects();
                push_fn_tail(&mut fp, &ps, &self.result_label(f.ret), f.errs.iter().map(String::as_str), eff.names(), (f.has_trust, f.has_arena_trust));
                self.error_types(&mut fp, &f.errs);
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
}

fn json_str_arr<'a>(items: impl IntoIterator<Item = &'a str>) -> String {
    format!("[{}]", items.into_iter().map(|s| format!("\"{}\"", json_esc(s))).collect::<Vec<_>>().join(","))
}

fn json_kv(k: &str, v: &str) -> String { format!("\"{k}\":\"{}\"", json_esc(v)) }

fn json_fields<'a>(arena: &Arena, fields: impl IntoIterator<Item = &'a FieldDecl>) -> Vec<String> {
    fields.into_iter().map(|f| json_field(f, &fmt_type_expr(arena, &f.ty), None)).collect()
}

fn json_field(f: &FieldDecl, ty: &str, offset: Option<u64>) -> String {
    let scope = if f.is_pkg { ",\"pkg\":true" } else { "" };
    let off = offset.map(|n| format!(",\"offset\":{n}")).unwrap_or_default();
    format!("{{{}{scope}{off},{}}}", json_kv("name", &f.name), json_kv("ty", ty))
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
