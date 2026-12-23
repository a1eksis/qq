use super::*;
use super::super::summary::build_summaries;
use crate::ast::{Arena, Program};
use crate::span::{DiagBag, SourceMap};

fn summaries(source: &str) -> (Checked, Summary) {
    summaries_in(source, None)
}

fn summaries_in(source: &str, standard: Option<&str>) -> (Checked, Summary) {
    let mut sm = SourceMap::new();
    let file = sm.add("summary.qq", None, source.into());
    let mut diags = DiagBag::default();
    let mut arena = Arena::default();
    let tokens = crate::lexer::lex(file, source, &mut diags);
    let mut module = crate::parser::parse_module(standard.unwrap_or("summary").into(), file, &tokens, &mut arena, &mut diags);
    module.is_std = standard.is_some();
    let checked = crate::check::check(Program { arena, modules: vec![module] }, &sm, &mut diags);
    assert!(!diags.has_errors(), "{}", diags.render_json(&sm));
    let facts = super::super::Facts::new(&checked);
    let summary = build_summaries(&checked, &sm, &facts);
    (checked, summary)
}

#[test]
fn standard_vector_scalar_copies_do_not_retain_source_storage() {
    let cases = [("numbers", "uint", false), ("records", "Plain", false),
        ("arrays", "uint[2]", false), ("strings", "str", true),
        ("pointers", "*uint", true), ("views", "View", true), ("nested", "str[1]", true)];
    let mut source = concat!(
        "struct Vec<T>: ptr *T, len,cap uint\nstruct Plain: n uint\nstruct View: data []byte\n",
        "Vec<T>.copy(s const []T) uses mem: trust { memcpy(ptr as *byte,s.ptr as const *byte,s.len*T.size) }\n",
        "Vec<T>.explicit(s const []T) uses mem: trust { memcpy((self.ptr+self.len*T.size) as *byte,s.ptr as const *byte,s.len*T.size) }\n",
        "Vec<T>.copy_descriptor(s *str) uses mem: trust { memcpy(ptr as *byte,s as const *byte,str.size) }\n",
        "descriptor(v *Vec<uint>,s *str) uses mem: v.copy_descriptor(s)\n",
    ).to_string();
    for (name, ty, _) in cases {
        source.push_str(&format!("{name}(v *Vec<{ty}>,s const []{ty}) uses mem: v.copy(s)\n"));
        source.push_str(&format!("{name}_explicit(v *Vec<{ty}>,s const []{ty}) uses mem: v.explicit(s)\n"));
    }
    for standard in [None, Some("vec")] {
        let (c, sum) = summaries_in(&source, standard);
        for (name, _, views) in cases {
            for suffix in ["", "_explicit"] {
                let name = format!("{name}{suffix}");
                let id = fid(&c, &name);
                assert_eq!(sum.stores.iter().any(|edge| edge.fid == id), views || standard.is_none(), "{standard:?} {name}");
            }
        }
        assert!(sum.stores.iter().any(|edge| edge.fid == fid(&c, "descriptor")));
    }
}

fn fid(c: &Checked, name: &str) -> u32 {
    c.fns.iter().find(|f| f.name == name).unwrap().id.0
}

#[test]
fn field_mutations_and_intra_struct_bindings_preserve_projection() {
    let (c, sum) = summaries(concat!(
        "struct Cell: data uint[2]\nCell.overwrite(): data=[0,0]\n",
        "struct Pair: left Cell, right Cell, view []uint\n",
        "Pair.bind(): trust { view=left.data[:] }\n",
        "Pair.explicit_bind(): trust { self.view=self.right.data[:] }\n",
        "Pair.change_left(): left.overwrite()\nPair.relay(): change_left()\n",
        "Pair.change_right(): self.right.overwrite()\nPair.close(): right.overwrite()\n",
        "struct Pool: data uint[2]\nPool.take() []uint: trust arena { data[:] }\nPool.normal() []uint: data[:]\n",
        "struct ArenaPair: pool Pool, view []uint\n",
        "ArenaPair.bind_arena(): trust { view=pool.take() }\n",
        "ArenaPair.bind_either(flag bool): trust { if flag { view=pool.take() } else { view=pool.normal() } }\n",
    ));
    for (name, fields) in [("change_left", 1), ("relay", 1), ("change_right", 2), ("close", (1 << 63) | 2)] {
        let effect = sum.fns[fid(&c, name) as usize];
        assert_eq!(effect.mut_p, 1, "{name}");
        assert_eq!(effect.mut_self_fmask, fields, "{name}");
    }
    for (name, src) in [("bind", 0), ("explicit_bind", 1)] {
        let f = fid(&c, name);
        let effect = sum.fns[f as usize];
        assert_eq!((effect.mut_p, effect.scalar_mut, effect.mut_self_fmask), (0, 1, 0));
        let edges: Vec<_> = sum.intra_edges.iter().filter(|e| e.fid == f).collect();
        assert_eq!(edges.len(), 1);
        assert_eq!((edges[0].dst_fidx, edges[0].src_fidx, edges[0].kind), (2, src, 0));
    }
    let f = fid(&c, "bind_arena");
    let edge = sum.intra_edges.iter().find(|e| e.fid == f).unwrap();
    assert_eq!((edge.dst_fidx, edge.src_fidx, edge.kind), (1, 0, 3));
    let f = fid(&c, "bind_either");
    assert!(sum.intra_edges.iter().any(|e| e.fid == f && e.kind == 0));
}

#[test]
fn retained_store_edges_propagate_receiver_and_global_destinations() {
    let (c, sum) = summaries(concat!(
        "struct Buf: out *str\n",
        "Buf.copy_buf(src *str) uses mem: memcpy(out as *byte,src as const *byte,str.size)\n",
        "struct Builder: out *str\n",
        "Builder.copy_builder(src *str) uses mem: memcpy(out as *byte,src as const *byte,str.size)\n",
        "struct Slot: text str\nmut saved=Slot{\"\"}\n",
        "write(dst *str,value str) uses mem: store(dst,value)\n",
        "capture(value str) uses mem state: write(&saved.text,value)\n",
        "direct(value str) uses state: saved.text=value\n",
        "Slot.emit(dst *str) uses mem: store(dst,text)\n",
        "forward(src *Slot,dst *str) uses mem: src.emit(dst)\n",
        "capture_receiver(src *Slot) uses mem state: src.emit(&saved.text)\n",
        "default_write(dst *str,value str,tag=0) uses mem: store(dst,value)\n",
        "capture_default(value str) uses mem state: default_write(value=value,dst=&saved.text)\n",
        "iface Writer: put(out *str,value str)\nstruct Impl: tag uint\n",
        "Impl.put(out *str,value str): *out=value\nrelay(w Writer,out *str,value str): w.put(out,value)\n",
        "bytes(dst *byte,src const *byte,n uint) uses mem: memcpy(dst,src,n)\n",
    ));
    for (name, dst_slot, src_slot) in [("copy_buf", 0, 1), ("copy_builder", 0, 1),
        ("write", 1, 2), ("emit", 1, 0), ("forward", 2, 1), ("relay", 2, 3), ("bytes", 1, 2)]
    {
        let f = fid(&c, name);
        assert!(sum.stores.iter().any(|e| (e.fid, e.dst_slot, e.src_slot) == (f, dst_slot, src_slot)), "{name}");
    }
    for name in ["capture", "direct", "capture_receiver", "capture_default"] {
        let effect = sum.fns[fid(&c, name) as usize];
        assert_eq!(effect.glob_p, 2, "{name}");
        assert_ne!(effect.glob_mut, 0, "{name}");
    }
}
