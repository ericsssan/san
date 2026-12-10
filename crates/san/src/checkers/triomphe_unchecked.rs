/// Detects calls to unsafe construction and initialization methods on
/// `triomphe::Arc`, `triomphe::ArcBorrow`, `triomphe::ThinArc`, and
/// `triomphe::UniqueArc`.
///
/// `triomphe` is a fork of `std::sync::Arc` optimized for Firefox's Servo engine,
/// widely used in high-performance Rust. Its unsafe APIs carry the same risks as
/// their `std::sync::Arc` equivalents, but target triomphe's distinct internal layout:
///
/// **`Arc::from_raw(ptr)` / `Arc::from_raw_slice(ptr)`**:
///   • `ptr` must have been produced by `Arc::into_raw` (or `Arc::as_ptr`) on a
///     live triomphe `Arc<T>` with the same type T
///   • Calling `from_raw` on a raw pointer from `std::sync::Arc::into_raw` or any
///     other allocator is UB (different allocation layout and reference-count field)
///   • Must call exactly once per `into_raw` — extra calls cause double-free,
///     missing calls cause a memory leak
///
/// **`ArcBorrow::from_ptr(ptr)`**:
///   • `ptr` must point to a live `triomphe::Arc<T>` allocation; the ArcBorrow does
///     not increment the count, so the referent must outlive the borrow
///   • Providing a pointer that is not a live Arc (or from a different Arc type)
///     is use-after-free or type confusion UB
///
/// **`ThinArc::from_raw(ptr)`**:
///   • Same ownership and layout requirements as `Arc::from_raw`, but for the
///     thin-pointer variant (header + slice in a single allocation)
///   • The pointer must have been produced by `ThinArc::into_raw`
///
/// **`UniqueArc::assume_init(arc)` / `assume_init_slice(arc)` / `assume_init_slice_with_header(arc)`**:
///   • Asserts that the memory managed by a `UniqueArc<MaybeUninit<T>>` is fully
///     initialized; calling this before all fields are written is an uninit read (UB)
///
/// Common bugs: reconstructing a triomphe Arc from a pointer produced by `std::sync::Arc`,
/// reconstructing after the last live Arc has already been dropped (use-after-free),
/// or calling `assume_init` before completing the initialization loop.
use crate::analysis::state::FreedKind;
use crate::analysis::transfer::first_arg_local;
use crate::{Checker, Finding, Severity};
use rustc_middle::mir::{Body, TerminatorKind};
use rustc_middle::ty::TyCtxt;

pub struct TriompheUnchecked;

impl Checker for TriompheUnchecked {
    fn check<'tcx>(&self, tcx: TyCtxt<'tcx>, body: &Body<'tcx>, flow: &crate::analysis::FlowResults) -> Vec<Finding> {
        let mut findings = Vec::new();

        for (bb, block_data) in body.basic_blocks.iter_enumerated() {
            let terminator = &block_data.terminator;
            let TerminatorKind::Call { func, args, .. } = &terminator.kind else { continue };
            let Some((def_id, _)) = func.const_fn_def() else { continue };

            let path = crate::items::item(tcx, def_id);
            if !path.crate_is("triomphe") {
                continue;
            }

            let is_from_raw = path.is_any(&[
                "triomphe::Arc::from_raw",
                "triomphe::Arc::from_raw_slice",
                "triomphe::ThinArc::from_raw",
                "triomphe::ArcBorrow::from_ptr",
            ]);

            let (fn_name, note) = if path.is("triomphe::ArcBorrow::from_ptr") {
                (
                    "triomphe::ArcBorrow::from_ptr",
                    "ptr must point to a live triomphe::Arc<T> allocation; the borrow does NOT \
                     increment the reference count — the Arc must outlive the ArcBorrow; \
                     using a pointer from a dropped Arc or a different allocator is use-after-free",
                )
            } else if path.is("triomphe::ThinArc::from_raw") {
                (
                    "triomphe::ThinArc::from_raw",
                    "ptr must have been produced by ThinArc::into_raw on a live ThinArc; \
                     the thin-arc layout (header + slice in one allocation) differs from \
                     std::sync::Arc — using a std Arc pointer is immediate UB",
                )
            } else if path.is_any(&["triomphe::Arc::from_raw", "triomphe::Arc::from_raw_slice"]) {
                (
                    "triomphe::Arc::from_raw",
                    "ptr must have been produced by triomphe::Arc::into_raw on a live Arc<T>; \
                     triomphe's internal layout differs from std::sync::Arc — do not mix pointers; \
                     must call exactly once per into_raw to avoid double-free or memory leak",
                )
            } else if path.is("triomphe::UniqueArc::assume_init_slice_with_header") {
                (
                    "UniqueArc::assume_init_slice_with_header",
                    "both the header and all slice elements must be fully initialized before this \
                     call; partial initialization is UB",
                )
            } else if path.is("triomphe::UniqueArc::assume_init_slice") {
                (
                    "UniqueArc::assume_init_slice",
                    "every element of the MaybeUninit<[T]> slice must be initialized before this \
                     call; partial initialization followed by assume_init_slice is UB",
                )
            } else if path.is("triomphe::UniqueArc::assume_init") {
                (
                    "UniqueArc::assume_init",
                    "all bytes of the MaybeUninit<T> must be written before calling assume_init; \
                     reading from any uninitialized field after this call is UB",
                )
            } else {
                continue;
            };

            // Flow-saturated: for from_raw variants, suppress when tracked and safe;
            // escalate when the pointer is already reconstituted (double-free).
            if is_from_raw {
                if let Some(state) = flow.state_before_terminator(tcx, body, bb) {
                    if let Some(arg_local) = first_arg_local(args) {
                        // Already freed → let ownership_double_free handle it; suppress Tier-1.
                        if !matches!(state.freed_kind(arg_local), FreedKind::NotFreed) {
                            continue;
                        }
                        // Tracked live-owned pointer → suppress Tier-1 (flow handles lifecycle).
                        if state.objects_for(arg_local).next().is_some() {
                            continue;
                        }
                    }
                }
            }

            findings.push(Finding {
                rule_id: "triomphe_unchecked",
                severity: Severity::Warning,
                span: terminator.source_info.span,
                message: format!("`{fn_name}` — {note}"),
            });
        }

        findings
    }
}
