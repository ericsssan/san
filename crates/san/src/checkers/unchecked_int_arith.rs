/// Detects calls to unchecked integer arithmetic operations:
/// `unchecked_add`, `unchecked_sub`, `unchecked_mul`, `unchecked_shl`,
/// `unchecked_shr`, `unchecked_neg`, `unchecked_div`, `unchecked_rem`,
/// `unchecked_div_exact`, `unchecked_shl_exact`, `unchecked_shr_exact`,
/// `unchecked_disjoint_bitor`, `unchecked_funnel_shl`, and `unchecked_funnel_shr`.
///
/// Unlike their checked or wrapping counterparts, these functions are
/// `unsafe` because overflow or an out-of-range shift is **undefined
/// behaviour**, not a panic or a wrapped result:
///
///   • `unchecked_add/sub/mul`: overflow of any signed or unsigned value
///     is UB — the optimizer may assume it cannot happen and eliminate
///     safety-critical branches that follow
///   • `unchecked_shl/shr`: shifting by ≥ bit-width is UB; shifting a
///     zero-sized integer (where bit-width == 0) by any amount is UB
///   • `unchecked_neg`: negating `T::MIN` is UB (no positive counterpart)
///   • `unchecked_div_exact`: divisor must be non-zero AND divide evenly AND
///     not be the `T::MIN / -1` overflow case (nightly `exact_div`)
///   • `unchecked_shl_exact` / `unchecked_shr_exact`: shift amount in range AND
///     no 1-bits in the shifted-out portion (nightly `exact_bitshifts`)
///   • `unchecked_disjoint_bitor`: both operands must have no overlapping 1-bits,
///     i.e. `self & rhs == 0` (nightly `disjoint_bitor`)
///
/// Stable since Rust 1.79 (unsigned) / 1.81 (signed/neg).
/// Analogous to unchecked arithmetic builtins in LLVM IR (`nuw`/`nsw` flags).
///
/// Common bugs: off-by-one that causes unsigned underflow (`unchecked_sub`),
/// multiplicative size computations that overflow on large inputs, forgetting
/// that `i8::MIN.unchecked_neg()` == UB not just "big".
use crate::analysis::transfer::uint_type_max;
use crate::{Checker, Finding, Severity};
use rustc_middle::mir::{Body, Operand, TerminatorKind};
use rustc_middle::ty::{TyCtxt, TyKind};

pub struct UncheckedIntArith;

/// Integer primitives plus `NonZero` (whose `unchecked_add`/`unchecked_mul`
/// have the same overflow precondition).
const INT_ARITH_OWNERS: &[&str] = &[
    "<i8>", "<i16>", "<i32>", "<i64>", "<i128>", "<isize>",
    "<u8>", "<u16>", "<u32>", "<u64>", "<u128>", "<usize>",
    "std::num::NonZero",
];

impl Checker for UncheckedIntArith {
    fn check<'tcx>(&self, tcx: TyCtxt<'tcx>, body: &Body<'tcx>, flow: &crate::analysis::FlowResults) -> Vec<Finding> {
        let mut findings = Vec::new();

        for (bb, block_data) in body.basic_blocks.iter_enumerated() {
            let terminator = &block_data.terminator;
            let TerminatorKind::Call { func, args, destination, .. } = &terminator.kind else { continue };
            let Some((def_id, _)) = func.const_fn_def() else { continue };

            let path = crate::items::item(tcx, def_id);
            if !path.owner_in(INT_ARITH_OWNERS) {
                continue;
            }

            let (fn_name, note) = if path.name_is("unchecked_add") {
                (
                    "unchecked_add",
                    "overflow is UB (not a panic or wrap); the optimizer may \
                     eliminate branches guarded by the assumption that addition cannot overflow",
                )
            } else if path.name_is("unchecked_sub") {
                (
                    "unchecked_sub",
                    "underflow is UB; unsigned underflow (lhs < rhs) and signed overflow \
                     are both immediate UB — use `checked_sub` or `wrapping_sub` if unsure",
                )
            } else if path.name_is("unchecked_mul") {
                (
                    "unchecked_mul",
                    "overflow is UB; multiplicative overflow on size/length values is a \
                     frequent source of allocator bugs (CVE-class: integer overflow → heap OOB)",
                )
            } else if path.name_is("unchecked_shl") {
                (
                    "unchecked_shl",
                    "shift amount must be < bit-width of the type; any larger shift is UB \
                     (not masked like `<<` in C — LLVM may produce poison)",
                )
            } else if path.name_is("unchecked_shr") {
                (
                    "unchecked_shr",
                    "shift amount must be < bit-width of the type; any larger shift is UB",
                )
            } else if path.name_is("unchecked_neg") {
                (
                    "unchecked_neg",
                    "negating T::MIN is UB (no positive counterpart); for i8: \
                     `(-128i8).unchecked_neg()` is immediately undefined behaviour",
                )
            } else if path.name_is("unchecked_div") {
                (
                    "unchecked_div",
                    "divisor must be non-zero; dividing by zero is UB (not a panic); \
                     for signed types T::MIN / -1 is also UB (nightly feature `division_unchecked`)",
                )
            } else if path.name_is("unchecked_rem") {
                (
                    "unchecked_rem",
                    "divisor must be non-zero; remainder with zero divisor is UB; \
                     for signed types T::MIN % -1 is also UB (nightly feature `division_unchecked`)",
                )
            } else if path.name_is("unchecked_div_exact") {
                (
                    "unchecked_div_exact",
                    "divisor must be non-zero, self must be exactly divisible by rhs (no remainder), \
                     and for signed types T::MIN / -1 is UB; all three conditions must hold simultaneously \
                     (nightly feature `exact_div`)",
                )
            } else if path.name_is("unchecked_shl_exact") {
                (
                    "unchecked_shl_exact",
                    "shift amount must be < bit-width; additionally the shifted-out bits must all \
                     be zero (no 1-bits lost); both conditions are UB if violated \
                     (nightly feature `exact_bitshifts`)",
                )
            } else if path.name_is("unchecked_shr_exact") {
                (
                    "unchecked_shr_exact",
                    "shift amount must be < bit-width; the shifted-out low bits must all be zero; \
                     both conditions are UB if violated \
                     (nightly feature `exact_bitshifts`)",
                )
            } else if path.name_is("unchecked_disjoint_bitor") {
                (
                    "unchecked_disjoint_bitor",
                    "self and rhs must have no overlapping set bits (self & rhs == 0); \
                     if any bit is set in both, the result is UB; the compiler uses this \
                     to emit a single OR without masking (nightly feature `disjoint_bitor`)",
                )
            } else if path.name_is("unchecked_funnel_shl") {
                (
                    "unchecked_funnel_shl",
                    "shift amount `n` must be < bit-width of the type; a funnel shift \
                     combines two integers `(self, low)` shifted left by `n` bits, \
                     taking the high bits from self and low bits from low; if n >= bit-width, \
                     the result is UB (nightly feature `funnel_shifts`, issue #145686)",
                )
            } else if path.name_is("unchecked_funnel_shr") {
                (
                    "unchecked_funnel_shr",
                    "shift amount `n` must be < bit-width of the type; a funnel shift \
                     combines two integers `(self, low)` shifted right by `n` bits; \
                     if n >= bit-width, the result is UB (nightly feature `funnel_shifts`, \
                     issue #145686)",
                )
            } else {
                continue;
            };

            // Flow suppression: suppress when const analysis can prove safety.
            if let Some(state) = flow.state_before_terminator(tcx, body, bb) {
                let arg_local = |idx: usize| -> Option<rustc_middle::mir::Local> {
                    args.get(idx).and_then(|a| match &a.node {
                        Operand::Move(p) | Operand::Copy(p) if p.projection.is_empty() => Some(p.local),
                        _ => None,
                    })
                };
                let a = arg_local(0);
                let b = arg_local(1);

                let suppressed = if path.name_is("unchecked_add") || path.name_is("unchecked_mul") {
                    // suppress when both operands have const_upper and their sum/product can't overflow
                    if let (Some(al), Some(bl)) = (a, b) {
                        let a_ub = state.const_upper.get(&al).copied();
                        let b_ub = state.const_upper.get(&bl).copied();
                        if let (Some(au), Some(bu)) = (a_ub, b_ub) {
                            let dest_ty = body.local_decls[destination.local].ty;
                            if let Some(type_max) = uint_type_max(dest_ty) {
                                if path.name_is("unchecked_add") {
                                    // au + bu <= type_max means no overflow
                                    au.checked_add(bu).map_or(false, |s| s <= type_max)
                                } else {
                                    // au * bu <= type_max means no overflow (use u128 to avoid overflow in the check)
                                    (au as u128).checked_mul(bu as u128).map_or(false, |p| p <= type_max as u128)
                                }
                            } else { false }
                        } else { false }
                    } else { false }
                } else if path.name_is("unchecked_sub") {
                    // suppress for unsigned when const_lower[a] >= const_upper[b]
                    if let (Some(al), Some(bl)) = (a, b) {
                        let a_lb = state.const_lower.get(&al).copied().unwrap_or(0);
                        let b_ub = state.const_upper.get(&bl).copied().unwrap_or(u64::MAX);
                        a_lb >= b_ub
                    } else { false }
                } else if path.name_is("unchecked_shl") || path.name_is("unchecked_shr")
                    || path.name_is("unchecked_shl_exact") || path.name_is("unchecked_shr_exact")
                {
                    let shift_upper = b.and_then(|local| state.const_upper.get(&local).copied());
                    a.is_some_and(|value| {
                        shift_range_proven(
                            shift_upper,
                            body.local_decls[value].ty.kind(),
                            tcx.data_layout.pointer_size().bits(),
                        )
                    })
                } else { false };

                if suppressed { continue; }
            }

            findings.push(Finding {
                rule_id: "unchecked_int_arith",
                severity: Severity::Warning,
                span: terminator.source_info.span,
                message: format!("`{fn_name}` — {note}"),
            });
        }

        findings
    }
}

fn shift_range_proven(shift_upper: Option<u64>, value_ty: &TyKind<'_>, pointer_bits: u64) -> bool {
    let width = match value_ty {
        TyKind::Int(ty) => ty.bit_width().unwrap_or(pointer_bits),
        TyKind::Uint(ty) => ty.bit_width().unwrap_or(pointer_bits),
        _ => return false,
    };
    shift_upper.is_some_and(|upper| upper < width)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustc_middle::ty::{IntTy, UintTy};

    #[test]
    fn shift_range_uses_integer_width() {
        for (ty, bits) in [
            (TyKind::Int(IntTy::I8), 8),
            (TyKind::Uint(UintTy::U16), 16),
            (TyKind::Int(IntTy::I32), 32),
            (TyKind::Uint(UintTy::U64), 64),
            (TyKind::Int(IntTy::I128), 128),
            (TyKind::Uint(UintTy::U128), 128),
        ] {
            assert!(shift_range_proven(Some(bits - 1), &ty, 32));
            assert!(!shift_range_proven(Some(bits), &ty, 32));
        }
    }

    #[test]
    fn shift_range_uses_target_pointer_width() {
        for ty in [TyKind::Int(IntTy::Isize), TyKind::Uint(UintTy::Usize)] {
            for pointer_bits in [16, 32, 64] {
                assert!(shift_range_proven(Some(pointer_bits - 1), &ty, pointer_bits));
                assert!(!shift_range_proven(Some(pointer_bits), &ty, pointer_bits));
            }
        }
    }

    #[test]
    fn shift_range_requires_an_upper_bound_and_an_integer_type() {
        assert!(!shift_range_proven(None, &TyKind::Uint(UintTy::U128), 64));
        assert!(!shift_range_proven(Some(0), &TyKind::Bool, 64));
    }
}
