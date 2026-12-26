use super::call::CallSite;
use super::collect::Checker;
use super::fx::FnCtx;
use super::*;

impl Checker<'_> {
    fn check_pos_args(&mut self, ctx: &mut FnCtx, label: &str, want: &[TyId], call: &CallSite<'_>) {
        self.check_arity(ctx, label, want.len(), call.args.len(), call.span);
        for (i, a) in call.args.iter().enumerate() {
            let exp = want.get(i).copied();
            let at = self.check_expr(call.arena, ctx, a.value, exp);
            if at != self.types.str_ && exp == Some(self.types.str_) && self.borrow_format(call.arena, ctx, a.value, at, self.types.str_) { continue; }
            if let Some(et) = exp { self.check_builtin_arg(ctx, call, label, i, at, et); }
        }
    }

    pub(super) fn check_builtin_call(&mut self, ctx: &mut FnCtx, b: Builtin, name: &str, call: &CallSite<'_>) -> TyId {
        self.non_generic(ctx, call);
        if matches!(b, Builtin::SizeOf | Builtin::AlignOf) {
            self.check_arity(ctx, name, 1, call.args.len(), call.span);
            let ty = call.args.first().map_or(self.types.error, |a| {
                self.resolve_type_expr_node(call.arena, ctx, a.value).unwrap_or_else(|| self.check_expr(call.arena, ctx, a.value, None))
            });
            if ty == self.types.error || !self.require_value_layout(ty, call.span, ctx.report) { return self.types.error; }
            ctx.read_only.insert(call.id);
            if ctx.report { let r = self.size_align_res(ty, b == Builtin::SizeOf); self.expr_res.insert(call.id, r); }
            return self.types.u64_;
        }
        if ctx.report { self.expr_res.insert(call.id, ExprRes::Builtin(b)); }
        if let Builtin::Cast(t) = b {
            self.check_arity(ctx, name, 1, call.args.len(), call.span);
            if !self.require_value_layout(t, call.span, ctx.report) { return self.check_args_untyped(ctx, call); }
            for a in call.args {
                let at = self.check_expr(call.arena, ctx, a.value, None);
                if self.cast_needs_mem(call.arena, ctx, a.value, at, t) { ctx.used_effects = ctx.used_effects.union(Effects::MEM); }
            }
            return t;
        }
        if let Builtin::DropVal(_) = b { return self.check_drop_val(ctx, call); }
        if matches!(b, Builtin::Load | Builtin::Store | Builtin::MemZero | Builtin::MemCopy) {
            return self.check_mem_builtin(ctx, b, name, call);
        }
        let (u, i, s, v, bl, f, u8t, w) = (self.types.u64_, self.types.i64_, self.types.str_, self.types.void, self.types.bool_, self.types.f64_, self.types.u8_, self.types.u32_);
        let (sm, im, am, nm, asm) = (Effects::SYNC.union(Effects::MEM), Effects::IO.union(Effects::MEM), Effects::ALLOC.union(Effects::MEM), Effects::NET.union(Effects::MEM), Effects::ALLOC.union(Effects::SYNC).union(Effects::MEM));
        use RuntimeFn as R;
        let (want, ret, eff): (&[TyId], TyId, Effects) = match b {
            Builtin::Rt(R::PrintStr | R::EprintStr) => (&[s], v, Effects::IO),
            Builtin::Rt(R::PrintU) => (&[u], v, Effects::IO),
            Builtin::Rt(R::PrintI) => (&[i], v, Effects::IO),
            Builtin::Rt(R::PrintF) => (&[f], v, Effects::IO),
            Builtin::Rt(R::Alloc) => (&[u], self.types.ptr(false, u8t), am),
            Builtin::Rt(R::Realloc | R::Free) => return self.check_alloc_builtin(ctx, b == Builtin::Rt(R::Realloc), name, call),
            Builtin::Rt(R::WriteFd | R::ReadFd) => { let p = self.types.ptr(b == Builtin::Rt(R::WriteFd), u8t); return self.check_fd_call(ctx, name, &[p, u], call); }
            Builtin::Rt(R::OpenFd) => (&[s, u, u], i, Effects::IO),
            Builtin::Rt(R::CloseFd | R::FileSize) => return self.check_fd_call(ctx, name, &[], call),
            Builtin::Rt(R::TruncateFd) => (&[u, u], i, Effects::IO),
            Builtin::Rt(R::FileSync) => (&[u, bl], i, Effects::IO),
            Builtin::Rt(R::SeekFd) => (&[u, i, i], i, Effects::IO),
            Builtin::Rt(R::PreadFd | R::PwriteFd) => {
                let p = self.types.ptr(b == Builtin::Rt(R::PwriteFd), u8t);
                return self.finish_rt_call(ctx, name, &[u, p, u, u], i, im, call);
            }
            Builtin::Rt(R::Stat) => {
                let words = self.types.array(u, 3);
                let out = self.types.ptr(false, words);
                return self.finish_rt_call(ctx, name, &[if name == "path_stat" { s } else { u }, out], i, Effects::IO, call);
            }
            Builtin::Rt(R::FileExists) => (&[s], bl, Effects::IO),
            Builtin::Rt(R::RemoveFile | R::Mkdir | R::ChmodExec | R::PathKind | R::RemoveDir) => (&[s], i, Effects::IO),
            Builtin::Rt(R::FsAt) => (&[i, u, s, s], i, Effects::IO),
            Builtin::ReadDir if call.args.len() == 2 => (&[s, i], self.types.opt(s), Effects::IO.union(Effects::ALLOC)),
            Builtin::Rt(R::Rename) => (&[s, s], i, Effects::IO),
            Builtin::Rt(R::ArgsLen | R::ClockNs | R::GetPid) => (&[], u, Effects::IO),
            Builtin::Rt(R::SignalInstall | R::SignalTake) => (&[], u, Effects::IO.union(Effects::SYNC)),
            Builtin::Rt(R::UnixMs) => (&[], i, Effects::IO),
            Builtin::Arg => (&[u], s, Effects::IO),
            Builtin::Rt(R::RunProc) => { let pu = self.types.ptr(false, u); return self.finish_rt_call(ctx, name, &[pu, pu, u], i, im, call); }
            Builtin::Getenv => (&[s], self.types.opt(s), Effects::IO),
            Builtin::ReadDir | Builtin::RealPath => (&[s], self.types.opt(s), Effects::IO.union(Effects::ALLOC)),
            Builtin::Rt(R::Exit) => (&[u], v, Effects::IO),
            Builtin::Rt(R::AtomicLoad | R::AtomicStore | R::AtomicAdd | R::AtomicSub | R::AtomicXchg | R::AtomicCas) => {
                let pu = self.types.ptr(false, u);
                let (w2, r2): (&[TyId], TyId) = match b { Builtin::Rt(R::AtomicLoad) => (&[pu], u), Builtin::Rt(R::AtomicStore) => (&[pu, u], v), Builtin::Rt(R::AtomicCas) => (&[pu, u, u], u), _ => (&[pu, u], u) };
                self.finish_rt_call(ctx, name, w2, r2, sm, call);
                if ctx.report && let Some(a) = call.args.first() && self.expr_ty[a.value.0 as usize] == pu
                    && let (Expr::AddrOf(place), span) = call.arena.get_expr(a.value)
                    && self.place_qualifiers(call.arena, ctx, *place).1
                {
                    self.diags.error("E116", span, "atomic operation requires an aligned uint");
                }
                return r2;
            }
            Builtin::Rt(R::ThreadSpawn) => {
                ctx.used_effects = ctx.used_effects.union(sm);
                self.check_arity(ctx, name, 2, call.args.len(), call.span);
                let fty = self.types.fn_ptr(vec![u], v);
                for (k, a) in call.args.iter().enumerate() {
                    let t = self.check_expr(call.arena, ctx, a.value, match k { 0 => Some(fty), 1 => Some(u), _ => None });
                    let sp = call.arena.get_expr(a.value).1;
                    if k == 0 && ctx.report && t != u && !self.types.can_widen(t, fty) {
                        self.diags.error("E116", sp, format!("thread_spawn expects 'fn(uint)' or 'uint', got '{}'", self.types.display(t)));
                    } else if k == 1 { self.check_builtin_arg(ctx, call, name, k, t, u); }
                }
                return u;
            }
            Builtin::Rt(R::ThreadJoin) => (&[u], i, sm),
            Builtin::Rt(R::ClockMs) => (&[bl], i, Effects::IO),
            Builtin::Rt(R::SleepNs) => (&[u], v, Effects::SYNC),
            Builtin::Rt(R::MutexLock | R::MutexUnlock | R::CondSignal | R::CondBroadcast) => (&[u], v, sm),
            Builtin::Rt(R::CpuCount) => (&[], u, Effects::IO),
            Builtin::Rt(R::MutexNew | R::CondNew) => (&[], u, asm),
            Builtin::Rt(R::MutexFree | R::CondFree) => (&[u], v, asm),
            Builtin::Rt(R::CondWait) => (&[u, u], v, sm),
            Builtin::Rt(R::CondWaitTimeout) => (&[u, u, u], bl, sm),
            Builtin::Rt(R::TcpConnect) if call.args.len() >= 4 => (&[s, u, bl, i], i, Effects::NET),
            Builtin::Rt(R::TcpConnect) if call.args.len() == 3 => (&[s, u, bl], i, Effects::NET),
            Builtin::Rt(R::TcpListen | R::TcpConnect) => (&[s, u], i, Effects::NET),
            Builtin::Rt(R::TcpLocalPort | R::TcpAccept) => (&[i], i, Effects::NET),
            Builtin::Rt(R::FdSetNonblock) => (&[i, bl], i, Effects::NET),
            Builtin::Rt(R::Reactor) => { let pu = self.types.ptr(false, u); return self.finish_rt_call(ctx, name, &[u, i, pu, u, i], i, nm, call); }
            Builtin::Rt(R::PollFds) => { let (pi, pu) = (self.types.ptr(false, i), self.types.ptr(false, u)); return self.finish_rt_call(ctx, name, &[pi, pu, pu, u, i], i, nm, call); }
            Builtin::Rt(R::Crc32U8) => (&[w, u8t], w, Effects::EMPTY),
            Builtin::Rt(R::Crc32U32) => (&[w, w], w, Effects::EMPTY),
            Builtin::Rt(R::Crc32U64) => (&[w, u], w, Effects::EMPTY),
            Builtin::Rt(R::Popcnt | R::Clz | R::Ctz | R::Bswap64) => (&[u], u, Effects::EMPTY),
            Builtin::Rt(R::Bswap32) => (&[w], w, Effects::EMPTY),
            Builtin::Rt(R::Umulh) => (&[u, u], u, Effects::EMPTY),
            Builtin::Rt(R::SysRandom) => { let pb = self.types.ptr(false, u8t); return self.finish_rt_call(ctx, name, &[pb, u], i, im, call); }
            Builtin::Rt(R::HashSeed) => (&[], u, Effects::EMPTY),
            Builtin::AsmU32(_) => return self.check_asm_u32_call(ctx, call),
            Builtin::Rt(R::Sha256Block) => return self.check_sha256_block(ctx, call),
            Builtin::Assert => (&[bl], v, Effects::EMPTY),
            Builtin::Trap => (&[], v, Effects::PANIC),
            Builtin::ComptimeError => return self.check_comptime_error(ctx, call),
            Builtin::AlignUp => (&[u, u], u, Effects::EMPTY),
            _ => unreachable!(),
        };
        self.finish_rt_call(ctx, name, want, ret, eff, call)
    }

    pub(super) fn builtin_effects(b: Builtin) -> Effects {
        use RuntimeFn as R;
        match b {
            Builtin::Load | Builtin::Store | Builtin::MemZero | Builtin::MemCopy | Builtin::Rt(R::Sha256Block) => Effects::MEM,
            Builtin::Rt(R::Alloc | R::Realloc | R::Free) => Effects::ALLOC.union(Effects::MEM),
            Builtin::Rt(R::WriteFd | R::ReadFd | R::PreadFd | R::PwriteFd | R::RunProc | R::SysRandom) => Effects::IO.union(Effects::MEM),
            Builtin::ReadDir | Builtin::RealPath => Effects::IO.union(Effects::ALLOC),
            Builtin::Rt(R::PrintStr | R::EprintStr | R::PrintU | R::PrintI | R::PrintF | R::OpenFd | R::CloseFd
                | R::FileSize | R::FileSync | R::SeekFd | R::Stat | R::FileExists | R::RemoveFile | R::Mkdir
                | R::ChmodExec | R::PathKind | R::RemoveDir | R::Rename | R::FsAt | R::ArgsLen | R::ClockNs | R::UnixMs
                | R::GetPid | R::Exit | R::CpuCount) | Builtin::Arg | Builtin::Getenv => Effects::IO,
            Builtin::Rt(R::SignalInstall | R::SignalTake) => Effects::IO.union(Effects::SYNC),
            Builtin::Rt(R::AtomicLoad | R::AtomicStore | R::AtomicAdd | R::AtomicSub | R::AtomicXchg | R::AtomicCas
                | R::ThreadSpawn | R::ThreadJoin | R::MutexLock | R::MutexUnlock | R::CondWait | R::CondSignal
                | R::CondBroadcast | R::CondWaitTimeout) => Effects::SYNC.union(Effects::MEM),
            Builtin::Rt(R::MutexNew | R::MutexFree | R::CondNew | R::CondFree) => Effects::ALLOC.union(Effects::SYNC).union(Effects::MEM),
            Builtin::Rt(R::ClockMs) => Effects::IO,
            Builtin::Rt(R::SleepNs) => Effects::SYNC,
            Builtin::Rt(R::PollFds | R::Reactor) => Effects::NET.union(Effects::MEM),
            Builtin::Rt(R::TcpListen | R::TcpConnect | R::TcpLocalPort | R::TcpAccept | R::FdSetNonblock) => Effects::NET,
            Builtin::AsmU32(_) => Effects::MMIO,
            Builtin::Trap => Effects::PANIC,
            _ => Effects::EMPTY,
        }
    }

    fn finish_rt_call(&mut self, ctx: &mut FnCtx, name: &str, want: &[TyId], ret: TyId, eff: Effects, call: &CallSite<'_>) -> TyId {
        ctx.used_effects = ctx.used_effects.union(eff);
        self.check_pos_args(ctx, name, want, call);
        ret
    }
}
