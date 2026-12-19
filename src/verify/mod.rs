//! Fast builtin-only static trap elimination pass (Stage 0).

mod check;
mod range;

use crate::mir::MirProgram;

/// Eliminate statically-proved TRAP_BOUNDS / TRAP_DIV0 / TRAP_ENS / TRAP_ASSERT / TRAP_INV.
/// Returns `(total_eliminated, bounds_eliminated, div0_eliminated)`.
pub fn eliminate_proven_traps(prog: &mut MirProgram) -> (usize, usize, usize) {
    check::eliminate_proven_traps(prog)
}
