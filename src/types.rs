use std::collections::{BTreeMap, BTreeSet, HashMap};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct TyId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StructId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EnumId(pub u32);
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IfaceId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FnId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GlobalId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ExternId(pub u32);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Ty {
    Error,
    Void,
    Bool,
    Int { bits: u8, signed: bool },
    Float { bits: u8 }, // 32 or 64
    Str,
    Bytes,
    Ptr { is_const: bool, inner: TyId },
    Slice(TyId),
    Array { inner: TyId, len: u64 },
    Opt(TyId),
    Struct(StructId),
    Enum(EnumId),
    /// 16-byte structural interface fat value `{ data: *byte, vtbl: *Vtbl }`.
    Iface(IfaceId),
    FnPtr { params: Vec<TyId>, ret: TyId },
    Closure { params: Vec<TyId>, ret: TyId, effects: Effects },
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Layout {
    pub size: u64,
    pub align: u64,
}

#[derive(Debug, Clone)]
pub struct StructFieldInfo {
    pub name: String,
    pub ty: TyId,
    pub offset: u64,
}

#[derive(Debug, Clone)]
pub struct StructInfo {
    pub module: usize,
    pub name: String,
    /// If instantiated from a generic template: `(template_module, template_name, concrete_args)`.
    pub generic_origin: Option<(usize, String, Vec<TyId>)>,
    pub packed: bool,
    pub fields: Vec<StructFieldInfo>,
    pub layout: Layout,
}

impl StructInfo {
    pub fn field_index(&self, name: &str) -> Option<usize> {
        self.fields.iter().position(|f| f.name == name)
    }
}

#[derive(Debug, Clone)]
pub struct EnumVariantInfo {
    pub name: String,
    /// `(field_name, ty, byte_offset_from_enum_start)` (empty for unit variants).
    pub fields: Vec<(String, TyId, u64)>,
}

#[derive(Debug, Clone)]
pub struct EnumInfo {
    pub module: usize,
    pub name: String,
    pub generic_origin: Option<(usize, String, Vec<TyId>)>,
    pub variants: Vec<EnumVariantInfo>,
    /// True if any variant carries payload fields (stored in memory, tag at offset 0).
    pub is_tagged: bool,
    pub layout: Layout,
}

impl EnumInfo {
    pub fn variant_index(&self, name: &str) -> Option<usize> {
        let name = if let Some((ty, variant)) = name.split_once('.') {
            if ty != self.generic_origin.as_ref().map_or(&self.name, |(_, n, _)| n) { return None; }
            variant
        } else { name };
        self.variants.iter().position(|v| v.name == name)
    }
}

#[derive(Debug, Clone)]
pub struct IfaceMethodInfo { pub name: String, pub params: Vec<(String, TyId)>, pub ret: TyId, pub effects: Effects }

#[derive(Debug, Clone)]
pub struct IfaceInfo { pub module: usize, pub name: String, pub methods: Vec<IfaceMethodInfo>, pub doc: String }

impl IfaceInfo {
    pub fn method_index(&self, name: &str) -> Option<usize> { self.methods.iter().position(|m| m.name == name) }
}

/// Unified effect bitmask (inspired by Rattle's unified-effects open question).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Effects(pub u16);

const EFFECT_TABLE: &[(Effects, &str)] = &[
    (Effects::MEM, "mem"),
    (Effects::ALLOC, "alloc"),
    (Effects::IO, "io"),
    (Effects::NET, "net"),
    (Effects::MMIO, "mmio"),
    (Effects::PANIC, "panic"),
    (Effects::DIV, "div"),
    (Effects::SYNC, "sync"),
];

impl Effects {
    pub const EMPTY: Self = Self(0);
    pub const MEM: Self = Self(1 << 0);
    pub const ALLOC: Self = Self(1 << 1);
    pub const IO: Self = Self(1 << 2);
    pub const NET: Self = Self(1 << 3);
    pub const MMIO: Self = Self(1 << 4);
    pub const PANIC: Self = Self(1 << 5);
    pub const DIV: Self = Self(1 << 6);
    pub const SYNC: Self = Self(1 << 7);
    pub const ALL: Self = Self(0x00ff);
    /// Effects strictly enforced on public functions (`div` is tracked informatively for `sigs`).
    pub const ENFORCED: Self = Self(Self::MEM.0 | Self::ALLOC.0 | Self::IO.0 | Self::NET.0 | Self::MMIO.0 | Self::PANIC.0 | Self::SYNC.0);

    pub fn from_name(s: &str) -> Option<Self> {
        if s == "trap" {
            return Some(Self::PANIC);
        }
        EFFECT_TABLE.iter().find(|&&(_, n)| n == s).map(|&(e, _)| e)
    }

    pub fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub fn diff(self, allowed: Self) -> Self {
        Self(self.0 & !allowed.0)
    }

    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub fn names(self) -> Vec<&'static str> {
        EFFECT_TABLE
            .iter()
            .filter(|&&(b, _)| (self.0 & b.0) != 0)
            .map(|&(_, n)| n)
            .collect()
    }

    pub fn format(self) -> String {
        self.names().join(" ")
    }
}

pub type ErrSet = BTreeSet<String>;

/// Single source of truth for built-in scalar type names (shared by lexer/parser/checker).
pub fn is_scalar_type_name(name: &str) -> bool {
    matches!(name, "void" | "bool" | "byte" | "u8" | "half" | "u16" | "word" | "u32" | "uint" | "u64" | "usize" | "i8" | "i16" | "i32" | "int" | "i64" | "isize" | "f32" | "f64" | "str" | "bytes")
}

/// Deterministic non-zero 32-bit FNV-1a hash for structural error tags (`0` = ok).
pub fn hash_err_tag(tag: &str) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for b in tag.bytes() {
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    if h == 0 { 1 } else { h }
}

pub struct TypeArena {
    pub tys: Vec<Ty>,
    map: HashMap<Ty, TyId>,
    pub structs: Vec<StructInfo>,
    pub enums: Vec<EnumInfo>,
    pub ifaces: Vec<IfaceInfo>,
    pub err_tags: BTreeMap<u32, String>,

    pub error: TyId,
    pub void: TyId,
    pub bool_: TyId,
    pub u8_: TyId,
    pub u16_: TyId,
    pub u32_: TyId,
    pub u64_: TyId,
    pub i8_: TyId,
    pub i16_: TyId,
    pub i32_: TyId,
    pub i64_: TyId,
    pub f32_: TyId,
    pub f64_: TyId,
    pub str_: TyId,
    pub bytes: TyId,
}

impl Default for TypeArena {
    fn default() -> Self {
        Self::new()
    }
}

impl TypeArena {
    pub fn new() -> Self {
        let mut a = Self {
            tys: Vec::new(),
            map: HashMap::new(),
            structs: Vec::new(),
            enums: Vec::new(),
            ifaces: Vec::new(),
            err_tags: BTreeMap::new(),
            error: TyId(0),
            void: TyId(0),
            bool_: TyId(0),
            u8_: TyId(0),
            u16_: TyId(0),
            u32_: TyId(0),
            u64_: TyId(0),
            i8_: TyId(0),
            i16_: TyId(0),
            i32_: TyId(0),
            i64_: TyId(0),
            f32_: TyId(0),
            f64_: TyId(0),
            str_: TyId(0),
            bytes: TyId(0),
        };
        a.error = a.intern(Ty::Error);
        a.void = a.intern(Ty::Void);
        a.bool_ = a.intern(Ty::Bool);
        a.u8_ = a.intern(Ty::Int { bits: 8, signed: false });
        a.u16_ = a.intern(Ty::Int { bits: 16, signed: false });
        a.u32_ = a.intern(Ty::Int { bits: 32, signed: false });
        a.u64_ = a.intern(Ty::Int { bits: 64, signed: false });
        a.i8_ = a.intern(Ty::Int { bits: 8, signed: true });
        a.i16_ = a.intern(Ty::Int { bits: 16, signed: true });
        a.i32_ = a.intern(Ty::Int { bits: 32, signed: true });
        a.i64_ = a.intern(Ty::Int { bits: 64, signed: true });
        a.f32_ = a.intern(Ty::Float { bits: 32 });
        a.f64_ = a.intern(Ty::Float { bits: 64 });
        a.str_ = a.intern(Ty::Str);
        a.bytes = a.intern(Ty::Bytes);
        a
    }

    pub fn intern(&mut self, ty: Ty) -> TyId {
        if let Some(&id) = self.map.get(&ty) {
            return id;
        }
        let id = TyId(self.tys.len() as u32);
        self.tys.push(ty.clone());
        self.map.insert(ty, id);
        id
    }

    pub fn get(&self, id: TyId) -> &Ty {
        &self.tys[id.0 as usize]
    }

    /// Registers an error tag; returns `(hash, Option<conflicting_existing_tag>)`.
    pub fn register_tag(&mut self, tag: &str) -> (u32, Option<String>) {
        let h = hash_err_tag(tag);
        let prev = self.err_tags.entry(h).or_insert_with(|| tag.to_owned());
        (h, (prev != tag).then(|| prev.clone()))
    }

    pub fn ptr(&mut self, is_const: bool, inner: TyId) -> TyId {
        self.intern(Ty::Ptr { is_const, inner })
    }

    pub fn slice(&mut self, inner: TyId) -> TyId {
        self.intern(Ty::Slice(inner))
    }

    pub fn array(&mut self, inner: TyId, len: u64) -> TyId {
        self.intern(Ty::Array { inner, len })
    }

    pub fn opt(&mut self, inner: TyId) -> TyId {
        self.intern(Ty::Opt(inner))
    }

    pub fn fn_ptr(&mut self, params: Vec<TyId>, ret: TyId) -> TyId {
        self.intern(Ty::FnPtr { params, ret })
    }

    pub fn closure(&mut self, params: Vec<TyId>, ret: TyId, effects: Effects) -> TyId {
        self.intern(Ty::Closure { params, ret, effects })
    }

    pub fn is_int(&self, id: TyId) -> bool {
        matches!(self.get(id), Ty::Int { .. })
    }

    pub fn is_float(&self, id: TyId) -> bool {
        matches!(self.get(id), Ty::Float { .. })
    }

    pub fn is_signed(&self, id: TyId) -> bool {
        matches!(self.get(id), Ty::Int { signed: true, .. })
    }

    pub fn is_scalar(&self, id: TyId) -> bool {
        match self.get(id) {
            Ty::Void | Ty::Bool | Ty::Int { .. } | Ty::Float { .. } | Ty::Ptr { .. } | Ty::FnPtr { .. } | Ty::Error => true,
            Ty::Enum(eid) => !self.enums[eid.0 as usize].is_tagged,
            Ty::Str | Ty::Bytes | Ty::Slice(_) | Ty::Array { .. } | Ty::Opt(_) | Ty::Struct(_) | Ty::Iface(_) | Ty::Closure { .. } => false,
        }
    }

    pub fn is_opt(&self, id: TyId) -> bool {
        matches!(self.get(id), Ty::Opt(_))
    }

    pub fn unwrap_opt(&self, id: TyId) -> Option<TyId> {
        match self.get(id) {
            Ty::Opt(inner) => Some(*inner),
            _ => None,
        }
    }

    #[inline]
    pub fn unwrap_opts(&self, mut id: TyId) -> TyId { while let Ty::Opt(i) = *self.get(id) { id = i; } id }

    pub fn is_iface(&self, id: TyId) -> bool { matches!(self.get(id), Ty::Iface(_)) }

    pub fn is_slice_like(&self, id: TyId) -> bool {
        matches!(self.get(id), Ty::Str | Ty::Bytes | Ty::Slice(_))
    }

    /// Returns `(struct_id, is_pointer)` for `S` or `*S` / `const *S`.
    pub fn struct_id_of(&self, id: TyId) -> Option<(StructId, bool)> {
        match *self.get(id) {
            Ty::Struct(s) => Some((s, false)),
            Ty::Ptr { inner, .. } => match *self.get(inner) {
                Ty::Struct(s) => Some((s, true)),
                _ => None,
            },
            _ => None,
        }
    }

    pub fn elem_ty(&self, id: TyId) -> Option<TyId> {
        match *self.get(id) {
            Ty::Str | Ty::Bytes => Some(self.u8_),
            Ty::Slice(t) | Ty::Array { inner: t, .. } | Ty::Ptr { inner: t, .. } => Some(t),
            _ => None,
        }
    }

    pub fn layout(&self, id: TyId) -> Layout {
        match *self.get(id) {
            Ty::Error | Ty::Void => Layout { size: 0, align: 1 },
            Ty::Bool => Layout { size: 1, align: 1 },
            Ty::Int { bits, .. } | Ty::Float { bits } => {
                let s = (bits as u64) / 8;
                Layout { size: s, align: s }
            }
            Ty::Ptr { .. } | Ty::FnPtr { .. } => Layout { size: 8, align: 8 },
            Ty::Enum(eid) => self.enums[eid.0 as usize].layout,
            Ty::Str | Ty::Bytes | Ty::Slice(_) | Ty::Iface(_) | Ty::Closure { .. } => Layout { size: 16, align: 8 },
            Ty::Opt(inner) => {
                let il = self.layout(inner);
                let align = il.align.max(8);
                let size = align_up(il.size.saturating_add(1), align).max(16);
                Layout { size, align }
            }
            Ty::Array { inner, len } => {
                let il = self.layout(inner);
                Layout {
                    size: il.size.saturating_mul(len),
                    align: il.align.max(1),
                }
            }
            Ty::Struct(sid) => self.structs[sid.0 as usize].layout,
        }
    }

    pub fn can_widen(&self, from: TyId, to: TyId) -> bool {
        if from == to || from == self.error || to == self.error {
            return true;
        }
        match (self.get(from), self.get(to)) {
            (Ty::Int { bits: a, signed: false }, Ty::Int { bits: b, signed: false }) => a <= b,
            (Ty::Int { bits: a, signed: true }, Ty::Int { bits: b, signed: true }) => a <= b,
            (Ty::Int { bits: a, signed: false }, Ty::Int { bits: b, signed: true }) => a < b,
            (Ty::Float { bits: 32 }, Ty::Float { bits: 64 }) => true,
            (Ty::Ptr { inner: a, .. }, Ty::Ptr { is_const: true, inner: b }) => a == b,
            (Ty::Array { inner, .. }, Ty::Bytes | Ty::Str) if *inner == self.u8_ => true,
            (Ty::Array { inner, .. }, Ty::Slice(s)) => inner == s,
            (Ty::Bytes, Ty::Str) => true,
            (Ty::Str, Ty::Bytes) => false,
            (Ty::Slice(s), Ty::Bytes | Ty::Str) if *s == self.u8_ => true,
            (Ty::Bytes, Ty::Slice(s)) if *s == self.u8_ => true,
            (Ty::Closure { params: p1, ret: r1, effects: e1 }, Ty::Closure { params: p2, ret: r2, effects: e2 }) => {
                p1 == p2 && r1 == r2 && (e1.0 & !e2.0) & Effects::ENFORCED.0 == 0
            }
            (_, Ty::Opt(inner)) => self.can_widen(from, *inner),
            _ => false,
        }
    }

    pub fn enum_id_of(&self, id: TyId) -> Option<(EnumId, bool)> {
        match *self.get(id) {
            Ty::Enum(e) => Some((e, false)),
            Ty::Ptr { inner, .. } => if let Ty::Enum(e) = *self.get(inner) { Some((e, true)) } else { None },
            _ => None,
        }
    }

    pub fn scalar_by_name(&self, name: &str) -> Option<TyId> {
        match name {
            "void" => Some(self.void),
            "bool" => Some(self.bool_),
            "byte" | "u8" => Some(self.u8_),
            "half" | "u16" => Some(self.u16_),
            "word" | "u32" => Some(self.u32_),
            "uint" | "u64" | "usize" => Some(self.u64_),
            "i8" => Some(self.i8_),
            "i16" => Some(self.i16_),
            "i32" => Some(self.i32_),
            "int" | "i64" | "isize" => Some(self.i64_),
            "f32" => Some(self.f32_),
            "f64" => Some(self.f64_),
            "str" => Some(self.str_),
            "bytes" => Some(self.bytes),
            _ => None,
        }
    }

    pub fn display(&self, id: TyId) -> String {
        let list = |ids: &[TyId]| ids.iter().map(|&t| self.display(t)).collect::<Vec<_>>().join(", ");
        let nominal = |name: &str, origin: &Option<(usize, String, Vec<TyId>)>| match origin {
            Some((_, n, args)) => format!("{n}<{}>", list(args)),
            None => name.to_owned(),
        };
        match self.get(id) {
            Ty::Error => "<err>".into(),
            Ty::Void => "void".into(),
            Ty::Bool => "bool".into(),
            Ty::Int { bits: 8, signed: false } => "byte".into(),
            Ty::Int { bits: 16, signed: false } => "half".into(),
            Ty::Int { bits: 32, signed: false } => "word".into(),
            Ty::Int { bits: 64, signed: false } => "uint".into(),
            Ty::Int { bits: 64, signed: true } => "int".into(),
            Ty::Int { bits, signed: true } => format!("i{bits}"),
            Ty::Int { bits, signed: false } => format!("u{bits}"),
            Ty::Float { bits } => format!("f{bits}"),
            Ty::Str => "str".into(),
            Ty::Bytes => "bytes".into(),
            Ty::Ptr { is_const: true, inner } => format!("const *{}", self.display(*inner)),
            Ty::Ptr { is_const: false, inner } => format!("*{}", self.display(*inner)),
            Ty::Slice(inner) => format!("[]{}", self.display(*inner)),
            Ty::Array { inner, len } => format!("{}[{len}]", self.display(*inner)),
            Ty::Opt(inner) => format!("?{}", self.display(*inner)),
            Ty::Struct(sid) => {
                let s = &self.structs[sid.0 as usize];
                if s.name.starts_with("__tup$") {
                    format!("({})", s.fields.iter().map(|f| self.display(f.ty)).collect::<Vec<_>>().join(", "))
                } else { nominal(&s.name, &s.generic_origin) }
            }
            Ty::Enum(eid) => {
                let e = &self.enums[eid.0 as usize];
                nominal(&e.name, &e.generic_origin)
            }
            Ty::Iface(iid) => self.ifaces[iid.0 as usize].name.clone(),
            Ty::FnPtr { params, ret } | Ty::Closure { params, ret, .. } => {
                let (head, eff) = match self.get(id) {
                    Ty::Closure { effects, .. } => ("Fn", *effects),
                    _ => ("fn", Effects::EMPTY),
                };
                let mut s = format!("{head}({})", list(params));
                if *ret != self.void { s.push(' '); s.push_str(&self.display(*ret)); }
                if !eff.is_empty() { s.push_str(" uses "); s.push_str(&eff.format()); }
                s
            }
        }
    }
}

pub const MAX_TYPE_BYTES: u64 = 1 << 30;
pub fn align_up(v: u64, align: u64) -> u64 { if align <= 1 { v } else { v.saturating_add(align - 1) & !(align - 1) } }
