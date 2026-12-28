/// Detects uses of `mem::transmute`.
///
/// `mem::transmute` in MIR is lowered to a `CastKind::Transmute` assignment,
/// not a function call. This checker scans MIR statements for that cast.
///
/// Every transmute is an assertion that two types are layout-compatible
/// (same size, alignment, and valid bit patterns). The compiler checks size,
/// but NOT alignment, validity invariants, or repr-stability.
///
/// Common bugs:
///   • `transmute::<&T, &U>()` — UB if T and U have different alignment
///   • `transmute::<&T, &[u8]>()` — leaks padding bytes, breaks provenance
///   • `transmute::<T, U>()` on `repr(Rust)` types — layout is NOT stable
///   • `transmute::<Fn, usize>()` — function pointer to integer is arch-specific
///
/// Real-world: RUSTSEC-2021-0120 (abomonation), RUSTSEC-2021-0032 (byte_struct),
/// and dozens of FFI boundary crates.
use crate::{Checker, Finding, Severity};
use rustc_hir::def_id::DefId;
use rustc_hir::intravisit::{self, Visitor};
use rustc_hir::{BodyId, Expr, ExprKind};
use rustc_middle::mir::{Body, CastKind, Rvalue, StatementKind};
use rustc_middle::ty::{TyCtxt, TyKind, TypeckResults};
use rustc_span::{Span, sym};

pub struct MemTransmute;

/// Where the source of the function or constant around `def_id` calls
/// `transmute`.
fn transmute_calls(tcx: TyCtxt<'_>, def_id: DefId) -> Vec<Span> {
    struct Calls<'tcx> {
        tcx: TyCtxt<'tcx>,
        types: &'tcx TypeckResults<'tcx>,
        found: Vec<Span>,
    }
    impl<'tcx> Visitor<'tcx> for Calls<'tcx> {
        type NestedFilter = rustc_middle::hir::nested_filter::OnlyBodies;

        fn maybe_tcx(&mut self) -> Self::MaybeTyCtxt {
            self.tcx
        }

        fn visit_nested_body(&mut self, id: BodyId) {
            let outer = std::mem::replace(&mut self.types, self.tcx.typeck_body(id));
            self.visit_body(self.tcx.hir_body(id));
            self.types = outer;
        }

        // By type, so that a call through a local alias of it counts too.
        fn visit_expr(&mut self, expr: &'tcx Expr<'tcx>) {
            if let ExprKind::Call(callee, _) = expr.kind
                && let TyKind::FnDef(id, _) = self.types.expr_ty(callee).kind()
                && self.tcx.is_diagnostic_item(sym::transmute, *id)
            {
                self.found.push(expr.span);
            }
            intravisit::walk_expr(self, expr);
        }
    }
    let Some(root) = tcx.typeck_root_def_id(def_id).as_local() else { return Vec::new() };
    let Some(body) = tcx.hir_maybe_body_owned_by(root) else { return Vec::new() };
    let mut calls = Calls { tcx, types: tcx.typeck(root), found: Vec::new() };
    calls.visit_body(body);
    calls.found
}

impl Checker for MemTransmute {
    fn check<'tcx>(&self, tcx: TyCtxt<'tcx>, body: &Body<'tcx>, flow: &crate::analysis::FlowResults) -> Vec<Finding> {
        let mut findings = Vec::new();
        // The calls to `transmute` in the source, looked up when needed.
        let mut written = None;

        for (bb, block_data) in body.basic_blocks.iter_enumerated() {
            if !flow.should_check_block(bb) {
                continue;
            }
            for statement in &block_data.statements {
                let StatementKind::Assign(assign) = &statement.kind else { continue };
                let (_, rhs) = &**assign;
                let Rvalue::Cast(CastKind::Transmute, operand, dst_ty) = rhs else { continue };

                // Skip compiler-synthesized transmutes (e.g. from vec![], Box deref,
                // slice::to_vec) — their spans come from inside macro expansions.
                // Only report transmutes whose span is directly in user-written code.
                if statement.source_info.span.from_expansion() {
                    continue;
                }

                let src_ty = operand.ty(&body.local_decls, tcx);

                // Skip known-safe stdlib transmute patterns that appear in MIR
                // even when user code contains no explicit mem::transmute:
                //   • NonNull<T> → *const/*mut T  (how Box::deref works in MIR)
                //   • *const ()  → usize           (RawVec's dangling-pointer sentinel)
                // Written by the user, they are reported like any other.
                let synthesized = match src_ty.kind() {
                    TyKind::Adt(adt, _) => {
                        crate::items::def_is(tcx, adt.did(), crate::items::NON_NULL)
                            && matches!(dst_ty.kind(), TyKind::RawPtr(..))
                    }
                    TyKind::RawPtr(pointee, _) => {
                        pointee.is_unit() && matches!(dst_ty.kind(), TyKind::Uint(_))
                    }
                    _ => false,
                };
                if synthesized
                    && !written
                        .get_or_insert_with(|| transmute_calls(tcx, body.source.def_id()))
                        .contains(&statement.source_info.span)
                {
                    continue;
                }
                findings.push(Finding {
                    rule_id: "mem_transmute",
                    severity: Severity::Warning,
                    span: statement.source_info.span,
                    message: format!(
                        "`mem::transmute` (`{src_ty}` → `{dst_ty}`) — verify alignment of \
                         both types, validity of all bit patterns in the target type, and \
                         repr-stability if either type is repr(Rust)"
                    ),
                });
            }
        }

        findings
    }
}
