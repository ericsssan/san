pub(crate) mod collection_bounds;
pub mod dataflow;
pub mod object;
pub mod precond;
pub mod state;
pub mod summary;
pub mod transfer;
pub mod typestate;

pub use dataflow::{compute_flow, compute_flow_for_summary, FlowResults};
pub use object::InitState;
pub use precond::{extract_precond_summary, PrecondSummary, PrecondSummaryMap};
pub use state::BlockState;
pub use summary::{FnSummary, SummaryMap, SUMMARY_BASE};
#[cfg(test)]
mod tests;
