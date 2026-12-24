"""Compiler conformance fixtures shared by both implementations."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

ALL_RT_PROFILES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("a64-dev", ("-t", "aarch64")),
    ("a64-rel", ("-t", "aarch64", "--release")),
    ("nat-dev", ("-t", "native")),
    ("nat-rel", ("-t", "native", "--release")),
)
ALL_RT_INTERP_PROFILES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("interp", ("-t", "interp")),
    *ALL_RT_PROFILES,
)
DEV_RT_PROFILES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("a64-dev", ("-t", "aarch64")),
    ("nat-dev", ("-t", "native")),
)
NAT_O3_PROFILES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("nat-o3", ("-t", "native", "-O3")),
    ("nat-o3-rel", ("-t", "native", "-O3", "--release")),
)
INTERP_ONLY_PROFILE: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("interp", ("-t", "interp")),
)

@dataclass(frozen=True)
class Case:
    name: str
    category: str
    kind: str  # "run" | "check"
    expected: str  # "pass" | "trap:0x05" | "err:E105" | "warn:E131"
    code: str
    profiles: tuple[tuple[str, tuple[str, ...]], ...] = ALL_RT_PROFILES
    check_flags: tuple[str, ...] = ()
    must_contain: tuple[str, ...] = ()
    must_not_contain_re: Optional[str] = None
    allow_extra: tuple[str, ...] = ()
    min_count: int = 1
    extra_files: tuple[tuple[str, str], ...] = ()
    src_rel: str = "main.qq"
    clear_qq_std: bool = False
    selfhost_strict: bool = False
    requires_extern: bool = False
    expected_file: str | None = None


def build_cases() -> list[Case]:
    from . import callbacks, composition, field_returns, operands, owned_fn, ownership_slots, ownership_steps
    from . import spatial, arithmetic, comparison, evaluation, constants, reflection, builtins, limits, types, effects
    from . import modules, declarations, initialization, parallel, moves, defer, escapes
    from . import aliasing, slices, splits, invalidation, views, fields, guards, mutability, indirect
    from . import cleanup_alias, iteration, transfer, projection, store_alias, cursor, wide_call, borrow_gaps
    from . import closures, destruction, replacement, replace, implicit, pending, discard, wire, view_coerce
    from . import temp_owner_drops

    return [
        *spatial.CASES,
        *arithmetic.CASES,
        *comparison.CASES,
        *operands.CASES,
        *evaluation.CASES,
        *constants.CASES,
        *reflection.CASES,
        *builtins.CASES,
        *limits.CASES,
        *types.CASES,
        *composition.CASES,
        *effects.CASES,
        *modules.CASES,
        *declarations.CASES,
        *initialization.CASES,
        *parallel.CASES,
        *moves.CASES,
        *ownership_steps.CASES,
        *callbacks.CASES,
        *owned_fn.CASES,
        *ownership_slots.CASES,
        *defer.CASES,
        *escapes.CASES,
        *aliasing.CASES,
        *slices.CASES,
        *splits.CASES,
        *iteration.CASES,
        *transfer.CASES,
        *projection.CASES,
        *store_alias.CASES,
        *borrow_gaps.CASES,
        *cursor.CASES,
        *wide_call.CASES,
        *cleanup_alias.CASES,
        *invalidation.CASES,
        *views.CASES,
        *mutability.CASES,
        *indirect.CASES,
        *fields.CASES,
        *field_returns.CASES,
        *guards.CASES,
        *closures.CASES,
        *destruction.CASES,
        *replacement.CASES,
        *replace.CASES,
        *implicit.CASES,
        *pending.CASES,
        *discard.CASES,
        *wire.CASES,
        *view_coerce.CASES,
        *temp_owner_drops.CASES,
    ]
