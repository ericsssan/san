/// Detects calls to `Box::downcast_unchecked`, `Rc::downcast_unchecked`,
/// `Arc::downcast_unchecked`, and the reference variants `downcast_unchecked_ref`
/// / `downcast_unchecked_mut` on `dyn Any` (nightly `#![feature(downcast_unchecked)]`).
///
/// These methods cast a `dyn Any` reference/smart-pointer to a concrete type
/// without checking whether the actual runtime type matches the requested type.
/// The checked variants return `Err`/`None` on mismatch; the unchecked variants
/// skip that check.
///
/// The caller must guarantee:
///   • The concrete type behind the `dyn Any` is exactly `T` — if it is any
///     other type, the returned `Box<T>` / `Rc<T>` / `Arc<T>` holds a value
///     of the wrong type; reading or dropping it is type-confusion UB
///   • After downcasting, the `dyn Any` must not be used again (ownership
///     is transferred for `Box`; reference-count bookkeeping transfers for
///     `Rc`/`Arc`)
///
/// Common bugs: type-erased plugin registries where the type ID of a registered
/// value is mismatched with the expected type at lookup time, or transmutation
/// of type IDs across crate boundaries.
///
/// Safe alternative: `Box::downcast::<T>()` returns `Ok(Box<T>)` or
/// `Err(Box<dyn Any>)` — use the unchecked form only when a prior type check
/// guarantees the type.
///
/// Nightly-only: `#![feature(downcast_unchecked)]`.
use crate::analysis::state::FreedKind;
use crate::analysis::transfer::first_arg_local;
use crate::{Checker, Finding, Severity};
use rustc_middle::mir::{Body, TerminatorKind};
use rustc_middle::ty::TyCtxt;

pub struct DowncastUnchecked;

impl Checker for DowncastUnchecked {
    fn check<'tcx>(&self, tcx: TyCtxt<'tcx>, body: &Body<'tcx>, flow: &crate::analysis::FlowResults) -> Vec<Finding> {
        let mut findings = Vec::new();

        for (bb, block_data) in body.basic_blocks.iter_enumerated() {
            let terminator = &block_data.terminator;
            let TerminatorKind::Call { func, args, .. } = &terminator.kind else { continue };
            let Some((def_id, _)) = func.const_fn_def() else { continue };

            let path = crate::items::item(tcx, def_id);
            use crate::items::{ARC, BOX, RC};
            let is_downcast = path.is_method_of_any(&[BOX, RC, ARC], "downcast_unchecked")
                || path.is_method_of_any(
                    &["<dyn std::any::Any>"],
                    "downcast_ref_unchecked",
                )
                || path.is_method_of_any(&["<dyn std::any::Any>"], "downcast_mut_unchecked");
            if !is_downcast {
                continue;
            }

            let fn_name = if path.name_is("downcast_ref_unchecked") {
                "downcast_ref_unchecked"
            } else if path.name_is("downcast_mut_unchecked") {
                "downcast_mut_unchecked"
            } else {
                "downcast_unchecked"
            };

            let container = if path.owner_is(RC) {
                "Rc<dyn Any>"
            } else if path.owner_is(ARC) {
                "Arc<dyn Any>"
            } else if path.owner_is("<dyn std::any::Any>") {
                "dyn Any"
            } else {
                "Box<dyn Any>"
            };

            // Escalate to a precise UAF when the smart pointer being downcast was
            // already reconstituted/freed on a reaching path.
            if let Some(state) = flow.state_before_terminator(tcx, body, bb) {
                if let Some(arg_local) = first_arg_local(args) {
                    match state.freed_kind(arg_local) {
                        FreedKind::Definite => {
                            findings.push(crate::checkers::uaf::uaf_finding(
                                terminator.source_info.span, "read", false));
                            continue;
                        }
                        FreedKind::Potential => {
                            findings.push(crate::checkers::uaf::uaf_finding(
                                terminator.source_info.span, "read", true));
                            continue;
                        }
                        FreedKind::NotFreed => {}
                    }
                }
            }

            findings.push(Finding {
                rule_id: "downcast_unchecked",
                severity: Severity::Warning,
                span: terminator.source_info.span,
                message: format!(
                    "`{fn_name}` on `{container}` (or `dyn Any`) — caller must guarantee \
                     the actual runtime type is exactly T; a type mismatch produces a \
                     reference to the wrong type (type-confusion UB); use the checked \
                     downcast or `Any::is::<T>()` guard first"
                ),
            });
        }

        findings
    }
}
