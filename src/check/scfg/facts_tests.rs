use super::*;
use crate::ast::{Arena, Program};
use crate::span::{DiagBag, SourceMap};
use crate::types::{EnumId, EnumInfo, EnumVariantInfo, Effects, IfaceId, IfaceInfo, Layout, StructFieldInfo, StructId, StructInfo};

fn checked() -> Checked {
    let mut sm = SourceMap::new();
    let file = sm.add("facts.qq", None, String::new());
    let mut diags = DiagBag::default();
    let mut arena = Arena::default();
    let tokens = crate::lexer::lex(file, "", &mut diags);
    let module = crate::parser::parse_module("facts".into(), file, &tokens, &mut arena, &mut diags);
    let c = crate::check::check(Program { arena, modules: vec![module] }, &sm, &mut diags);
    assert!(!diags.has_errors(), "{}", diags.render_json(&sm));
    c
}

fn record(c: &mut Checked, name: &str) -> (TyId, StructId) {
    let sid = StructId(c.types.structs.len() as u32);
    c.types.structs.push(StructInfo {
        module: 0, name: name.into(), generic_origin: None, packed: false, opaque: false,
        owned_invoke: None, erased_signature: None, fields: vec![], layout: Layout::default(),
    });
    (c.types.intern(Ty::Struct(sid)), sid)
}

fn fields(c: &mut Checked, sid: StructId, types: &[TyId]) {
    c.types.structs[sid.0 as usize].fields = types.iter().enumerate().map(|(i, &ty)| {
        StructFieldInfo { name: format!("f{i}"), ty, offset: 0 }
    }).collect();
}

fn enumeration(c: &mut Checked, name: &str) -> (TyId, EnumId) {
    let eid = EnumId(c.types.enums.len() as u32);
    c.types.enums.push(EnumInfo {
        module: 0, name: name.into(), generic_origin: None, non_exhaustive: false, variants: vec![],
        is_tagged: true, layout: Layout::default(),
    });
    (c.types.intern(Ty::Enum(eid)), eid)
}

fn variants(c: &mut Checked, eid: EnumId, types: &[TyId]) {
    c.types.enums[eid.0 as usize].variants = vec![
        EnumVariantInfo { name: "Empty".into(), fields: vec![] },
        EnumVariantInfo {
            name: "Value".into(),
            fields: types.iter().enumerate().map(|(i, &ty)| (format!("f{i}"), ty, 0)).collect(),
        },
    ];
}

fn parity(c: &Checked, context: &str) {
    let facts = Facts::new(c);
    for i in 0..c.types.tys.len() {
        let ty = TyId(i as u32);
        let expected = super::super::safety_util::is_escape_ty(&c.types, ty, &mut Vec::new());
        assert_eq!(facts.escape(ty), expected, "{context} {ty:?} {:?}", c.types.get(ty));
    }
    let missing = super::super::fx::NO_TY;
    assert_eq!(facts.escape(missing), super::super::safety_util::is_escape_ty(&c.types, missing, &mut Vec::new()));
}

#[test]
fn cached_escape_matches_recursive_classifier_at_graph_boundaries() {
    let mut c = checked();
    let (uint, text, error, void) = (c.types.u64_, c.types.str_, c.types.error, c.types.void);
    let ptr = c.types.intern(Ty::Ptr { is_const: false, inner: error });
    let slice = c.types.intern(Ty::Slice { is_const: true, inner: error });
    let zero_view = c.types.intern(Ty::Array { inner: text, len: 0 });
    let nonempty_view = c.types.intern(Ty::Array { inner: text, len: 1 });
    let zero_scalar = c.types.intern(Ty::Array { inner: uint, len: 0 });
    let some_view = c.types.intern(Ty::Opt(zero_view));
    let some_error = c.types.intern(Ty::Opt(error));
    let fnptr = c.types.intern(Ty::FnPtr { params: vec![text], ret: slice });
    let closure = c.types.intern(Ty::Closure { params: vec![], ret: void, effects: Effects::EMPTY });
    let iface_id = IfaceId(c.types.ifaces.len() as u32);
    c.types.ifaces.push(IfaceInfo { module: 0, name: "Empty".into(), methods: vec![], doc: String::new() });
    let iface = c.types.intern(Ty::Iface(iface_id));

    let (nested_enum, eid) = enumeration(&mut c, "Nested");
    variants(&mut c, eid, &[some_view, some_error]);
    let (nested, sid) = record(&mut c, "NestedRecord");
    fields(&mut c, sid, &[zero_scalar, nested_enum]);

    let (erased, sid) = record(&mut c, "ErasedFn");
    fields(&mut c, sid, &[text, ptr, nested]);
    c.types.structs[sid.0 as usize].erased_signature = Some(fnptr);
    let erased_zero = c.types.intern(Ty::Array { inner: erased, len: 0 });
    let (erased_wrapper, sid) = record(&mut c, "ErasedWrapper");
    fields(&mut c, sid, &[erased_zero, erased]);
    let erased_ptr = c.types.intern(Ty::Ptr { is_const: true, inner: erased });
    let (erased_enum, eid) = enumeration(&mut c, "ErasedEnum");
    variants(&mut c, eid, &[erased_wrapper]);

    let (self_cycle, sid) = record(&mut c, "SelfCycle");
    fields(&mut c, sid, &[self_cycle]);
    let (a, sa) = record(&mut c, "CycleA");
    let (b, sb) = record(&mut c, "CycleB");
    fields(&mut c, sa, &[b]);
    fields(&mut c, sb, &[a]);
    let (seeded_a, sa) = record(&mut c, "SeededA");
    let (seeded_b, sb) = record(&mut c, "SeededB");
    fields(&mut c, sa, &[seeded_b, text]);
    fields(&mut c, sb, &[seeded_a]);
    let (enum_cycle, eid) = enumeration(&mut c, "EnumCycle");
    let (enum_record, sid) = record(&mut c, "EnumRecord");
    variants(&mut c, eid, &[enum_record]);
    fields(&mut c, sid, &[enum_cycle]);
    let (seeded_enum, eid) = enumeration(&mut c, "SeededEnum");
    let (seeded_record, sid) = record(&mut c, "SeededRecord");
    variants(&mut c, eid, &[seeded_record, some_view]);
    fields(&mut c, sid, &[seeded_enum]);

    let mut standard = c.program.modules[0].clone();
    standard.name = "std_mem".into();
    standard.is_std = true;
    let module = c.program.modules.len();
    c.program.modules.push(standard);
    let (uninit, sid) = record(&mut c, "UninitView");
    fields(&mut c, sid, &[text]);
    c.types.structs[sid.0 as usize].generic_origin = Some((module, "Uninit".into(), vec![text]));

    parity(&c, "boundaries");
    let facts = Facts::new(&c);
    for ty in [ptr, slice, zero_view, nonempty_view, some_view, closure, iface, nested_enum, nested,
        erased_ptr, seeded_a, seeded_b, seeded_enum, seeded_record, uninit] {
        assert!(facts.escape(ty), "{ty:?}");
    }
    for ty in [error, void, uint, zero_scalar, some_error, fnptr, erased, erased_wrapper,
        erased_zero, erased_enum, self_cycle, a, b, enum_cycle, enum_record] {
        assert!(!facts.escape(ty), "{ty:?}");
    }
}

fn next(seed: &mut u64) -> usize {
    *seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
    (*seed >> 32) as usize
}

#[test]
fn cached_escape_matches_recursive_classifier_on_generated_graphs() {
    for trial in 0..24u64 {
        let mut c = checked();
        let mut seed = trial + 1;
        let (uint, text, bytes, error) = (c.types.u64_, c.types.str_, c.types.bytes, c.types.error);
        let ptr = c.types.intern(Ty::Ptr { is_const: false, inner: uint });
        let slice = c.types.intern(Ty::Slice { is_const: false, inner: uint });
        let fnptr = c.types.intern(Ty::FnPtr { params: vec![text], ret: ptr });
        let mut pool = vec![uint, text, bytes, error, ptr, slice, fnptr];
        let mut records = Vec::new();
        let mut enums = Vec::new();
        for i in 0..12 {
            let (ty, sid) = record(&mut c, &format!("Record{i}"));
            records.push(sid);
            pool.push(ty);
            let (ty, eid) = enumeration(&mut c, &format!("Enum{i}"));
            enums.push(eid);
            pool.push(ty);
        }
        for _ in 0..24 {
            let inner = pool[next(&mut seed) % pool.len()];
            let ty = match next(&mut seed) % 4 {
                0 => Ty::Opt(inner),
                1 => Ty::Array { inner, len: 0 },
                2 => Ty::Array { inner, len: 3 },
                _ => Ty::Ptr { is_const: true, inner },
            };
            pool.push(c.types.intern(ty));
        }
        for sid in records {
            let values: Vec<_> = (0..next(&mut seed) % 4)
                .map(|_| pool[next(&mut seed) % pool.len()]).collect();
            fields(&mut c, sid, &values);
            if next(&mut seed) & 3 == 0 {
                c.types.structs[sid.0 as usize].erased_signature = Some(fnptr);
            }
        }
        for eid in enums {
            let values: Vec<_> = (0..next(&mut seed) % 4)
                .map(|_| pool[next(&mut seed) % pool.len()]).collect();
            variants(&mut c, eid, &values);
        }
        parity(&c, &format!("trial {trial}"));
    }
}
