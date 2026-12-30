/// Detects calls to constructors that bypass a type's invariant, by name (any
/// `unsafe fn new_unchecked`, and `unchecked_new`: `NonNull`, `Pin`, `NotNan`,
/// bitvec indices, ..), and to the `NonZero` functions below.
///
/// `NonZero::new_unchecked` itself is checked by its safety contract in
/// `contracts/std.toml`, under the same rule.
///
/// NonZero types are niche-optimized: `Option<NonZeroU32>` has the same size as
/// `u32`, using 0 as the None discriminant. A `NonZeroU32` with value zero
/// corrupts the niche: it has the same bit pattern as `None`.
///
/// `NonZero::from_mut_unchecked` (nightly `#![feature(nonzero_from_mut)]`):
///   • The value behind the reference must not be zero, or be set to zero
///
/// `NonZero::unchecked_add(self, rhs: T) -> NonZero<T>` (nightly
/// `#![feature(nonzero_ops)]`):
///   • The sum `self + rhs` must not overflow T (wrapping to any value including zero is UB)
///   • The result must be non-zero (if rhs is negative and cancels self, result is zero = UB)
///
/// `NonZero::unchecked_mul(self, rhs: NonZero<T>) -> NonZero<T>` (nightly
/// `#![feature(nonzero_ops)]`):
///   • The product must not overflow T — overflow that wraps to zero breaks the NonZero
///     invariant and corrupts the Option<NonZero<T>> niche
///
/// The safe alternatives are the checked constructors, which return an
/// `Option` or a `Result`.
use crate::analysis::transfer::{first_arg_local, operand_is_nonzero, ty_is_nonzero};
use crate::{Checker, Finding, Severity};
use rustc_middle::mir::{Body, TerminatorKind};
use rustc_middle::ty::TyCtxt;

pub struct NonZeroNewUnchecked;

impl Checker for NonZeroNewUnchecked {
    fn check<'tcx>(&self, tcx: TyCtxt<'tcx>, body: &Body<'tcx>, flow: &crate::analysis::FlowResults) -> Vec<Finding> {
        let mut findings = Vec::new();

        for (bb, block_data) in body.basic_blocks.iter_enumerated() {
            let terminator = &block_data.terminator;
            let TerminatorKind::Call { func, args, destination, .. } = &terminator.kind else { continue };
            let Some((def_id, _)) = func.const_fn_def() else { continue };

            let path = crate::items::item(tcx, def_id);
            // Has a contract (contracts/std.toml).
            if path.is("std::num::NonZero::new_unchecked") {
                continue;
            }
            // `new_unchecked` is matched by exact name on purpose: the rule
            // covers every type's invariant-bypassing constructor (NonNull,
            // NotNan, Pin, bitvec indices, ..). Only an `unsafe fn` of
            // that name has a precondition, so a safe look-alike is skipped.
            let (fn_name, msg) = if path.name_is("new_unchecked")
                && tcx.fn_sig(def_id).skip_binder().safety().is_unsafe()
            {
                (
                    "new_unchecked",
                    "the caller must satisfy the type's invariant; bypassing the checked \
                     constructor may produce an invalid value — immediate UB if the invariant \
                     is violated (e.g., zero for NonZero, NaN for NotNan wrapper types); \
                     use the checked constructor (returns Option/Result) instead",
                )
            } else if path.is("std::num::NonZero::from_mut_unchecked") {
                (
                    "NonZero::from_mut_unchecked",
                    "caller must ensure the value is never set to zero through the returned \
                     `&mut NonZero<T>`; if zero is written, the NonZero invariant is broken \
                     and all subsequent uses that rely on the niche (e.g. Option<NonZero<T>>) \
                     are UB; use `NonZero::from_mut` for the checked version (nightly)",
                )
            } else if path.is_method("std::num::NonZero", &["unchecked_add"]) {
                (
                    "NonZero::unchecked_add",
                    "self + rhs must not overflow T and must not produce zero; overflow or a \
                     zero result breaks the NonZero invariant and corrupts the \
                     Option<NonZero<T>> niche (UB); use checked_add or saturating_add instead \
                     (nightly `nonzero_ops`)",
                )
            } else if path.is_method("std::num::NonZero", &["unchecked_mul"]) {
                (
                    "NonZero::unchecked_mul",
                    "self * rhs must not overflow T; overflow that wraps to zero breaks the \
                     NonZero invariant and corrupts the Option<NonZero<T>> niche (UB); \
                     use checked_mul or saturating_mul instead (nightly `nonzero_ops`)",
                )
            } else if path.name_is("unchecked_new") {
                (
                    "unchecked_new",
                    "the caller must satisfy the type's invariant (e.g., not NaN for float \
                     wrappers); an invalid value produces immediate UB; use the checked \
                     constructor (returns Option/Result) instead",
                )
            } else {
                continue;
            };

            // Suppress when the argument is proven ≠ 0 on all reaching paths
            // (e.g. guarded by `if n != 0`, `if n > 0`, `assert!(n != 0)`).
            // Only applies to new_unchecked/from_mut_unchecked — unchecked_add/mul
            // have overflow as an additional condition we cannot prove here.
            if path.name_in(&["new_unchecked", "unchecked_new"])
                || path.is("std::num::NonZero::from_mut_unchecked")
            {
                if let Some(state) = flow.state_before_terminator(tcx, body, bb) {
                    // nonzero (a nonzero literal, `if n != 0`, `n.get()` on a
                    // NonZero) discharges only a constructor whose *result* is
                    // NonZero/NonNull: `BitIdx::new_unchecked(200)` is nonzero
                    // and still out of range. finite (`if !x.is_nan()`) likewise
                    // discharges only `NotNan`'s invariant, not some other float
                    // wrapper's (`Positive::new_unchecked(-1.0)`).
                    let dest_ty = destination.ty(body, tcx).ty;
                    if ty_is_nonzero(tcx, dest_ty)
                        && args.first().is_some_and(|a| operand_is_nonzero(&state, &a.node))
                    {
                        continue;
                    }
                    if crate::items::ty_is_any(tcx, dest_ty, &["ordered_float::NotNan"])
                        && first_arg_local(args).is_some_and(|arg| state.local_is_finite(arg))
                    {
                        continue;
                    }
                }
            }

            findings.push(Finding {
                rule_id: "nonzero_new_unchecked",
                severity: Severity::Warning,
                span: terminator.source_info.span,
                message: format!("`{fn_name}` — {msg}"),
            });
        }

        findings
    }

    /// Every suppression proves the callee's only precondition: a nonzero
    /// argument for a constructor of a NonZero/NonNull, a non-NaN one for
    /// `NotNan`.
    fn proves_whole_contract(&self) -> bool {
        true
    }
}
