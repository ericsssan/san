use std::collections::BTreeSet;
use std::rc::Rc;

use rustc_middle::mir::{BasicBlock, BasicBlockData, Body, TerminatorKind, UnwindAction};
use rustc_middle::ty::TyCtxt;

use crate::analysis::precond::PrecondSummaryMap;
use crate::analysis::state::BlockState;
use crate::analysis::summary::SummaryMap;
use crate::analysis::transfer::{apply_statement, apply_terminator, refine_switchint_edge, seed_param_type_facts};

pub struct FlowResults {
    /// Stable fixpoint state at the entry of each basic block.
    /// `None` means the block is unreachable.
    pub entry_states: Vec<Option<BlockState>>,
    /// The interprocedural summaries this body was analyzed against, so checkers
    /// can tell which calls free which parameter (e.g. a `deallocate(p)` whose
    /// summary reconstitutes param 0). Empty during summary extraction itself.
    pub summaries: Rc<SummaryMap>,
    /// Precondition summaries: which callee arguments must satisfy which
    /// properties (nonzero, ascii, bounded) for the callee to not UB.
    /// Populated by a pre-pass in the main analysis driver; `None` during the
    /// summary extraction pass (when precond summaries are not yet available).
    pub precond_summaries: Option<Rc<PrecondSummaryMap>>,
}

impl FlowResults {
    /// Flow results that prove nothing: every block reports no state, so a
    /// checker that consults flow to suppress a finding cannot. Running a
    /// checker against this shows which sites it *covers* regardless of what
    /// the real analysis proved (see the `unsafe_fn_call` pass in `run_checks`).
    pub fn without_facts(body: &Body<'_>, summaries: &Rc<SummaryMap>) -> Self {
        FlowResults {
            entry_states: vec![None; body.basic_blocks.len()],
            summaries: Rc::clone(summaries),
            precond_summaries: None,
        }
    }

    pub fn state_at(&self, bb: BasicBlock) -> Option<&BlockState> {
        self.entry_states.get(bb.index()).and_then(|s| s.as_ref())
    }

    /// Recompute the state at the terminator of `bb` by replaying statements
    /// over the stored entry state. Returns `None` if `bb` is unreachable.
    pub fn state_before_terminator<'tcx>(
        &self,
        tcx: TyCtxt<'tcx>,
        body: &Body<'tcx>,
        bb: BasicBlock,
    ) -> Option<BlockState> {
        let mut state = self.state_at(bb)?.clone();
        for stmt in &body.basic_blocks[bb].statements {
            apply_statement(&mut state, tcx, body, stmt);
        }
        Some(state)
    }

    /// Recompute the state at an arbitrary `Location` by replaying the block's
    /// statements up to (but not including) `location.statement_index`. For a
    /// terminator location (`statement_index == statements.len()`) this is the
    /// same as `state_before_terminator`. Returns `None` if unreachable.
    pub fn state_at_location<'tcx>(
        &self,
        tcx: TyCtxt<'tcx>,
        body: &Body<'tcx>,
        location: rustc_middle::mir::Location,
    ) -> Option<BlockState> {
        let mut state = self.state_at(location.block)?.clone();
        let block = &body.basic_blocks[location.block];
        let upto = location.statement_index.min(block.statements.len());
        for stmt in &block.statements[..upto] {
            apply_statement(&mut state, tcx, body, stmt);
        }
        Some(state)
    }
}

/// Forward worklist fixpoint over `body`. Findings are NOT generated here —
/// this is pure state computation. Call `FlowChecker::check_flow` afterwards.
pub fn compute_flow<'tcx>(
    tcx: TyCtxt<'tcx>,
    body: &Body<'tcx>,
    summaries: &Rc<SummaryMap>,
) -> FlowResults {
    let mut initial = BlockState::default();
    seed_param_type_facts(&mut initial, tcx, body);
    let entry_states = run_fixpoint(tcx, body, initial, summaries);
    FlowResults { entry_states, summaries: Rc::clone(summaries), precond_summaries: None }
}

/// Like `compute_flow` but seeds the entry block with the raw-pointer
/// parameters marked as `RawOwned`. Used during summary extraction so the
/// analysis models the effect of the function on its own arguments.
pub fn compute_flow_for_summary<'tcx>(
    tcx: TyCtxt<'tcx>,
    body: &Body<'tcx>,
    summaries: &SummaryMap,
) -> FlowResults {
    use crate::analysis::summary::summary_initial_state;
    let entry_states = run_fixpoint(tcx, body, summary_initial_state(body), summaries);
    FlowResults { entry_states, summaries: Rc::new(SummaryMap::new()), precond_summaries: None }
}

/// Extra changes a block's entry state may take, beyond one per predecessor,
/// before its numeric bounds are widened. Acyclic merges change a block at most
/// once per predecessor, so only loop heads go past the threshold.
const WIDEN_AFTER: usize = 2;

/// Internal worklist fixpoint engine, returning the per-block entry states.
fn run_fixpoint<'tcx>(
    tcx: TyCtxt<'tcx>,
    body: &Body<'tcx>,
    mut initial_state: BlockState,
    summaries: &SummaryMap,
) -> Vec<Option<BlockState>> {
    let num_blocks = body.basic_blocks.len();
    let mut entry_states: Vec<Option<BlockState>> = vec![None; num_blocks];
    // How often each block's entry state has grown; past the threshold the
    // numeric bounds are widened so loops converge (see widen_bounds_from).
    let mut changes: Vec<usize> = vec![0; num_blocks];

    // Seed the entry block.
    initial_state.collection_bounds.seed_address_taken(body);
    entry_states[0] = Some(initial_state);

    // Pending blocks, taken in reverse postorder so a merge block waits for its
    // forward predecessors. Collection facts name a receiver by where it came
    // from, and a merge can rename it. Facts carried past the merge from only
    // one side would then use the old name and never agree with the new one.
    let order = body.basic_blocks.reverse_postorder();
    let mut position = vec![0; num_blocks];
    for (index, bb) in order.iter().enumerate() {
        position[bb.index()] = index;
    }
    let mut worklist = BTreeSet::from([position[0]]);

    while let Some(next) = worklist.pop_first() {
        let bb = order[next];

        let entry = match &entry_states[bb.index()] {
            Some(s) => s.clone(),
            None => continue,
        };

        // Compute exit state.
        let mut state = entry;
        let block_data = &body.basic_blocks[bb];
        for stmt in &block_data.statements {
            apply_statement(&mut state, tcx, body, stmt);
        }
        apply_terminator(&mut state, tcx, body, bb, &block_data.terminator, summaries);

        // Propagate to each successor. For a `SwitchInt` on a comparison
        // temporary, refine the per-edge state so the taken branch records the
        // proven bound (e.g. `if idx <= len` → `bounded_or_eq` on the `then`
        // edge). An accessor result is available only on the call's return edge.
        for succ in block_successors(block_data) {
            let mut edge_state = state.clone();
            edge_state.collection_bounds.terminator_edge(tcx, body, &block_data.terminator.kind, succ);
            refine_switchint_edge(&mut edge_state, &block_data.terminator, succ);
            let changed = match &entry_states[succ.index()] {
                None => {
                    entry_states[succ.index()] = Some(edge_state);
                    true
                }
                Some(existing) => {
                    let (mut merged, changed) = existing.join_with(&edge_state);
                    if changed {
                        changes[succ.index()] += 1;
                        let preds = body.basic_blocks.predecessors()[succ].len();
                        if changes[succ.index()] > preds + WIDEN_AFTER {
                            merged.widen_bounds_from(existing);
                        }
                        entry_states[succ.index()] = Some(merged);
                    }
                    changed
                }
            };
            if changed {
                worklist.insert(position[succ.index()]);
            }
        }
    }

    entry_states
}

fn block_successors(block_data: &BasicBlockData<'_>) -> Vec<BasicBlock> {
    let term = &block_data.terminator;
    use TerminatorKind::*;
    match &term.kind {
        Goto { target, .. } => vec![*target],
        SwitchInt { targets, .. } => targets.all_targets().to_vec(),
        Return | Unreachable | CoroutineDrop | TailCall { .. } => vec![],
        Call { target, unwind, .. } => {
            let mut succs = Vec::new();
            if let Some(t) = target {
                succs.push(*t);
            }
            push_unwind(&mut succs, unwind);
            succs
        }
        Drop { target, unwind, .. } => {
            let mut succs = vec![*target];
            push_unwind(&mut succs, unwind);
            succs
        }
        Assert { target, unwind, .. } => {
            let mut succs = vec![*target];
            push_unwind(&mut succs, unwind);
            succs
        }
        FalseEdge { real_target, imaginary_target } => {
            vec![*real_target, *imaginary_target]
        }
        FalseUnwind { real_target, unwind } => {
            let mut succs = vec![*real_target];
            push_unwind(&mut succs, unwind);
            succs
        }
        Yield { resume, drop, .. } => {
            let mut succs = vec![*resume];
            if let Some(d) = drop {
                succs.push(*d);
            }
            succs
        }
        InlineAsm { targets, unwind, .. } => {
            let mut succs: Vec<BasicBlock> = targets.to_vec();
            push_unwind(&mut succs, unwind);
            succs
        }
        UnwindResume | UnwindTerminate(_) => vec![],
    }
}

fn push_unwind(succs: &mut Vec<BasicBlock>, unwind: &UnwindAction) {
    if let UnwindAction::Cleanup(bb) = unwind {
        succs.push(*bb);
    }
}
