use super::{Decl, Module, Span, TypeExpr};

#[derive(Debug, Clone)]
pub struct FieldDecl {
    pub name: String,
    pub ty: TypeExpr,
    pub is_pkg: bool,
    pub span: Span,
}

impl FieldDecl {
    pub(crate) fn is_public(&self) -> bool { !self.is_pkg && !self.name.starts_with('_') }
}

impl Decl {
    pub(crate) fn name_and_pkg(&self) -> Option<(&str, bool)> {
        Some(match self {
            Self::Fn(f) => (&f.name, f.is_pkg),
            Self::Struct { name, is_pkg, .. } | Self::Enum { name, is_pkg, .. }
            | Self::Const { name, is_pkg, .. } => (name, *is_pkg),
            Self::Global { name, .. } | Self::Iface { name, .. } | Self::ErrAlias { name, .. }
            | Self::ExternFn { name, .. } => (name, false),
            Self::Test { .. } => return None,
        })
    }

    pub(crate) fn has_public_name(&self) -> bool {
        self.name_and_pkg().is_some_and(|(name, pkg)| !pkg && !name.starts_with('_'))
    }

    fn pkg_name(&self) -> Option<&str> {
        let (name, pkg) = self.name_and_pkg()?;
        (pkg && !matches!(self, Self::Fn(f) if f.recv.is_some())).then_some(name)
    }
}

impl Module {
    pub(crate) fn outside(&self, from: &Module) -> bool {
        self.origin == 0 || self.origin != from.origin
    }

    pub(crate) fn hides(&self, from: &Module, name: &str) -> bool {
        self.has_pkg && self.outside(from) && self.pkg_item(name)
    }

    pub(crate) fn pkg_item(&self, name: &str) -> bool {
        self.has_pkg && self.decls.iter().any(|d| d.pkg_name() == Some(name))
    }
}
