/// Detects calls to `MaybeUninit::assume_init*` and similar "assume initialized"
/// patterns, plus direct access to uninitialized buffer memory via
/// `tokio::io::ReadBuf` unsafe methods.
///
/// `MaybeUninit::assume_init*` — asserts memory is initialized when it may not be;
/// reads from uninitialized bytes is immediate UB.
///
/// `ReadBuf::assume_init(n)` — marks n bytes as initialized without writing them;
/// unwritten bytes become readable by the buffer consumer (UB).
///
/// `ReadBuf::inner_mut()` / `ReadBuf::unfilled_mut()` — return `&mut [MaybeUninit<u8>]`
/// bypassing the ReadBuf initialization tracking; reading from returned uninitialized
/// bytes before writing is UB; `inner_mut` additionally allows shrinking the
/// initialized portion by writing fewer bytes than tracked.
use crate::analysis::InitState;
use crate::{Checker, Finding, Severity};
use rustc_middle::mir::{Body, TerminatorKind};
use rustc_middle::ty::TyCtxt;

pub struct AssumeInit;

/// Types with `assume_init*` methods: `MaybeUninit`, `[MaybeUninit<T>]`, and
/// the `Box`/`Rc`/`Arc`/`UniqueArc` of `MaybeUninit` constructors.
const ASSUME_INIT_OWNERS: &[&str] = &[
    crate::items::MAYBE_UNINIT,
    "<[std::mem::MaybeUninit]>",
    crate::items::BOX,
    crate::items::RC,
    crate::items::ARC,
    "?std::rc::UniqueRc",
    "?std::sync::UniqueArc",
    "triomphe::UniqueArc",
];

impl Checker for AssumeInit {
    fn check<'tcx>(&self, tcx: TyCtxt<'tcx>, body: &Body<'tcx>, flow: &crate::analysis::FlowResults) -> Vec<Finding> {
        let mut findings = Vec::new();

        for (bb, block_data) in body.basic_blocks.iter_enumerated() {
            let terminator = &block_data.terminator;
            let TerminatorKind::Call { func, args, .. } = &terminator.kind else { continue };

            let Some((def_id, _)) = func.const_fn_def() else { continue };
            let path = crate::items::item(tcx, def_id);

            const NAMES: &[&str] = &[
                "assume_init",
                "assume_init_ref",
                "assume_init_mut",
                "assume_init_slice",
                "assume_init_slice_with_header",
            ];
            let (fn_name, msg) = if path.name_in(NAMES) && path.owner_in(ASSUME_INIT_OWNERS) {
                (
                    NAMES.iter().copied().find(|n| path.name_is(n)).unwrap_or("assume_init"),
                    "all bytes must be fully initialized before calling `assume_init`; \
                     reading uninitialized memory is immediate UB",
                )
            } else if path.is("tokio::io::ReadBuf::assume_init") {
                (
                    "ReadBuf::assume_init",
                    "marks the first n bytes of the unfilled region as initialized without \
                     writing to them; caller must have actually written n bytes before this call; \
                     unwritten bytes become readable by the buffer consumer (UB)",
                )
            } else if path.is("tokio::io::ReadBuf::inner_mut") {
                (
                    "ReadBuf::inner_mut",
                    "returns the entire backing buffer as &mut [MaybeUninit<u8>], bypassing \
                     ReadBuf's initialization tracking; reading from uninitialized bytes is UB; \
                     writing fewer bytes than previously tracked shrinks the initialized region \
                     invisibly, causing future readers to observe stale uninitialized data",
                )
            } else if path.is("tokio::io::ReadBuf::unfilled_mut") {
                (
                    "ReadBuf::unfilled_mut",
                    "returns the unfilled portion of the buffer as &mut [MaybeUninit<u8>]; \
                     reading from returned bytes before writing to them is UB; \
                     caller must use assume_init() to register any bytes actually written",
                )
            } else {
                continue;
            };

            // Suppress `assume_init` / `assume_init_ref` / `assume_init_mut` findings when
            // the receiver/self local is provably initialized according to the flow lattice.
            // Only suppress for MaybeUninit::assume_init* variants (not ReadBuf methods).
            if path.is_method(
                crate::items::MAYBE_UNINIT,
                &["assume_init", "assume_init_ref", "assume_init_mut"],
            ) {
                // The receiver is the first argument (MaybeUninit methods take self by value
                // or by reference; the MIR arg[0] is the MaybeUninit local).
                if let Some(state) = flow.state_before_terminator(tcx, body, bb) {
                    if let Some(recv_local) = args
                        .first()
                        .and_then(|a| match &a.node {
                            rustc_middle::mir::Operand::Move(p)
                            | rustc_middle::mir::Operand::Copy(p) => Some(p.local),
                            _ => None,
                        })
                    {
                        if matches!(state.init.get(&recv_local), Some(InitState::Initialized)) {
                            continue;
                        }
                    }
                }
            }

            findings.push(Finding {
                rule_id: "assume_init",
                severity: Severity::Warning,
                span: terminator.source_info.span,
                message: format!("`{fn_name}` — {msg}"),
            });
        }

        findings
    }
}
