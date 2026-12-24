//! Structural equality eligibility for value structs, arrays and optional payloads.

use super::collect::Checker;
use super::fx::NO_TY;
use super::safety_util::std_short_name;
use crate::ast::{Arena, Expr, ExprId, Stmt, StmtId, TypeExpr};
use crate::types::{StructId, Ty, TyId};

// Give untyped aggregate literals a peer even when every branch constructs one.
pub(super) fn contextual(arena: &Arena, id: ExprId, depth: u8) -> bool {
    if depth > 32 { return false; }
    let tail = |body: &[StmtId]| body.last().is_some_and(|&s| {
        matches!(arena.get_stmt(s).0, Stmt::Expr(e) if contextual(arena, *e, depth + 1))
    });
    match arena.get_expr(id).0 {
        Expr::ArrayLit(_) | Expr::StructLit { ty: None, .. } => true,
        Expr::StructLit { ty: Some(TypeExpr::Tuple(ts)), .. } => ts.is_empty(),
        Expr::IfExpr { then_body, elifs, else_body, .. } =>
            tail(then_body) && tail(else_body) && elifs.iter().all(|(_, _, body)| tail(body)),
        Expr::MatchExpr { arms, .. } => !arms.is_empty() && arms.iter().all(|arm| tail(&arm.body)),
        Expr::Trust { body, .. } => tail(body),
        _ => false,
    }
}

impl Checker<'_> {
    fn is_std_opaque_handle(&self, sid: StructId) -> bool {
        let si = &self.types.structs[sid.0 as usize];
        let base = si.generic_origin.as_ref().map_or(si.name.as_str(), |o| o.1.as_str());
        matches!(
            (std_short_name(self.mod_meta(), si.module), base),
            (Some("sync"), "Mutex" | "Cond" | "Thread" | "Barrier" | "RwLock" | "Semaphore" | "MutexGuard" | "RwReadGuard" | "RwWriteGuard" | "SemGuard" | "Pool")
            | (Some("par"), "Future" | "Scope" | "LockGuard" | "Locked" | "Shared" | "SharedLock" | "OneShot")
            | (Some("async"), "Waker") | (Some("net"), "TcpStream" | "TcpListener" | "UdpSocket" | "Poller")
            | (Some("fs"), "File") | (Some("http"), "Server") | (Some("h2"), "H2Conn") | (Some("cell"), "SyncCell") | (Some("box"), "Box")
        )
    }

    pub(super) fn supports_agg_eq(&self, ty: TyId) -> bool {
        matches!(self.types.get(ty), Ty::Struct(_) | Ty::Array { .. }) && self.supports_eq_ty(ty, 0)
    }

    pub(super) fn supports_opt_eq(&self, left: TyId, right: TyId) -> bool {
        self.types.opt_eq_ty(left, right).is_some_and(|ty| self.supports_eq_ty(ty, 0))
    }

    fn supports_eq_ty(&self, ty: TyId, depth: u32) -> bool {
        if ty == NO_TY || ty == self.types.error || depth > 64 { return false; }
        match *self.types.get(ty) {
            Ty::Bool | Ty::Int { .. } | Ty::Float { .. } | Ty::Ptr { .. } | Ty::FnPtr { .. } | Ty::Str | Ty::Bytes => true,
            Ty::Slice { inner, .. } => inner == self.types.u8_,
            Ty::Enum(eid) => !self.types.enums[eid.0 as usize].is_tagged,
            Ty::Array { inner, .. } | Ty::Opt(inner) => self.supports_eq_ty(inner, depth + 1),
            Ty::Struct(sid) => {
                if self.is_str_buf(sid)
                    || self.types.owned_invoke(sid).is_some()
                    || self.explicit_close(ty)
                    || super::safety::thread::is_uninit_struct(&self.types, self.mod_meta(), sid)
                    || super::safety::thread::is_interior_mut_struct(&self.types, self.mod_meta(), sid)
                    || self.is_std_opaque_handle(sid)
                {
                    return false;
                }
                let fields: Vec<TyId> = self.types.structs[sid.0 as usize].fields.iter().map(|f| f.ty).collect();
                fields.into_iter().all(|ft| self.supports_eq_ty(ft, depth + 1))
            }
            Ty::Void | Ty::Error | Ty::Iface(_) | Ty::Closure { .. } => false,
        }
    }
}
