/// Detects calls to `extern "C"` (and other ABI) foreign functions declared
/// within the current workspace crate.
///
/// Every call to a foreign function is unconditionally `unsafe`. The caller must:
///   • Match the C ABI exactly: argument types, sizes, sign, alignment, and
///     calling convention must agree with the foreign declaration; ABI mismatch
///     silently corrupts registers and the stack
///   • Satisfy all preconditions of the foreign API: null-check pointers before
///     passing, ensure buffers are large enough, respect required initialization
///     order (e.g. calling `SSL_library_init` before `SSL_new`)
///   • Manage ownership correctly: C functions that return heap-allocated memory
///     require a paired free call via the *same* allocator; mixing allocators
///     causes mismatched-free crashes
///   • Ensure thread-safety: many C libraries require external locking or are
///     not safe to call concurrently without explicit synchronization
///   • Handle error codes: C conventions return error codes (not Rust Results);
///     ignoring `errno` or return values is a common source of logic errors
///
/// Note: this checker only flags foreign functions declared directly in the
/// workspace crate (`extern "C" { fn ... }` blocks in your code). Calls to
/// foreign functions in dependencies (e.g. libc) are not flagged to avoid noise.
///
/// Common bugs: passing `*mut T` where `*const T` is expected (implicit C const),
/// off-by-one in buffer-size arguments, calling after the C library is torn down,
/// forgetting to null-terminate strings passed to C.
use crate::analysis::state::FreedKind;
use crate::checkers::uaf::uaf_finding;
use crate::{Checker, Finding, Severity};
use rustc_hir::Safety;
use rustc_middle::mir::{Body, Operand, TerminatorKind};
use rustc_middle::ty::{TyCtxt, TyKind};

pub struct ForeignFn;

impl Checker for ForeignFn {
    fn check<'tcx>(&self, tcx: TyCtxt<'tcx>, body: &Body<'tcx>, flow: &crate::analysis::FlowResults) -> Vec<Finding> {
        let mut findings = Vec::new();

        for (bb, block_data) in body.basic_blocks.iter_enumerated() {
            let terminator = &block_data.terminator;
            let TerminatorKind::Call { func, args, .. } = &terminator.kind else { continue };
            let Some((def_id, _)) = func.const_fn_def() else { continue };

            if !tcx.is_foreign_item(def_id) {
                continue;
            }
            // Only flag foreign functions declared in the current crate to
            // avoid noise from libc / system-call wrappers in dependencies.
            if !def_id.is_local() {
                continue;
            }

            // Check each raw-pointer argument for freed_kind — passing a freed
            // pointer to a foreign function is a use-after-free.
            if let Some(state) = flow.state_before_terminator(tcx, body, bb) {
                let mut uaf_found = false;
                for arg in args.iter() {
                    let Some(local) = (match &arg.node {
                        Operand::Move(p) | Operand::Copy(p) if p.projection.is_empty() => Some(p.local),
                        _ => None,
                    }) else { continue };
                    if !matches!(body.local_decls[local].ty.kind(), TyKind::RawPtr(..)) {
                        continue;
                    }
                    match state.freed_kind(local) {
                        FreedKind::Definite => {
                            findings.push(uaf_finding(terminator.source_info.span, "read", false));
                            uaf_found = true;
                        }
                        FreedKind::Potential => {
                            findings.push(uaf_finding(terminator.source_info.span, "read", true));
                            uaf_found = true;
                        }
                        FreedKind::NotFreed => {}
                    }
                }
                if uaf_found { continue; }
            }

            // A foreign item declared `safe fn` (Rust 2024 `unsafe extern`
            // block) carries its proof obligation at the declaration; calls to
            // it need no `unsafe` and are not an audit site.
            if tcx.fn_sig(def_id).skip_binder().safety() == Safety::Safe {
                continue;
            }

            let path = tcx.def_path_str(def_id);
            findings.push(Finding {
                rule_id: "foreign_fn",
                severity: Severity::Warning,
                span: terminator.source_info.span,
                message: format!(
                    "`{path}` is a foreign (`extern`) function — verify ABI match, pointer \
                     validity, buffer sizes, ownership transfer, error-code handling, and \
                     thread-safety per the foreign API contract"
                ),
            });
        }

        findings
    }
}
