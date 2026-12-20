use std::collections::{HashMap, HashSet};

use rustc_middle::mir::{
    BasicBlock, BinOp, Body, Local, Operand, Place, ProjectionElem, Rvalue, StatementKind,
    TerminatorKind,
};
use rustc_middle::ty::{TyCtxt, TyKind, UintTy};

use super::transfer::operand_local;
use crate::items;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Receiver {
    root: Local,
    deref: bool,
    fields: Vec<usize>,
}

/// Proofs from resolved standard Vec accessors. Unknown calls and indirect
/// writes discard this state because they can reach a receiver or index by alias.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct CapacityFacts {
    borrows: HashMap<Local, Receiver>,
    copies: HashMap<Local, Local>,
    reads: HashMap<Local, Receiver>,
    comparisons: HashMap<Local, (Local, Receiver, bool)>,
    bounds: HashSet<(Local, Receiver)>,
}

impl CapacityFacts {
    pub fn intersect(&mut self, other: &Self) -> bool {
        let before = self.borrows.len()
            + self.copies.len()
            + self.reads.len()
            + self.comparisons.len()
            + self.bounds.len();
        self.borrows
            .retain(|key, value| other.borrows.get(key) == Some(value));
        self.copies
            .retain(|key, value| other.copies.get(key) == Some(value));
        self.reads
            .retain(|key, value| other.reads.get(key) == Some(value));
        self.comparisons
            .retain(|key, value| other.comparisons.get(key) == Some(value));
        self.bounds.retain(|value| other.bounds.contains(value));
        before
            != self.borrows.len()
                + self.copies.len()
                + self.reads.len()
                + self.comparisons.len()
                + self.bounds.len()
    }

    fn forget(&mut self, local: Local) {
        self.borrows
            .retain(|key, receiver| *key != local && receiver.root != local);
        self.copies
            .retain(|key, source| *key != local && *source != local);
        self.reads
            .retain(|key, receiver| *key != local && receiver.root != local);
        self.comparisons.retain(|key, (index, receiver, _)| {
            *key != local && *index != local && receiver.root != local
        });
        self.bounds
            .retain(|(index, receiver)| *index != local && receiver.root != local);
    }

    fn referent(&self, body: &Body<'_>, local: Local) -> Option<Receiver> {
        if let Some(receiver) = self.borrows.get(&local) {
            return Some(receiver.clone());
        }
        // Reference arguments can serve as roots. A local loaded or returned
        // from elsewhere needs an explicit borrow with a known place.
        (local.as_usize() > 0
            && local.as_usize() <= body.arg_count
            && matches!(body.local_decls[local].ty.kind(), TyKind::Ref(..)))
        .then_some(Receiver {
            root: local,
            deref: true,
            fields: Vec::new(),
        })
    }

    fn borrowed_place(&self, body: &Body<'_>, place: Place<'_>) -> Option<Receiver> {
        let mut projection = place.projection.iter().peekable();
        let mut receiver = if matches!(projection.peek(), Some(ProjectionElem::Deref)) {
            projection.next();
            self.referent(body, place.local)?
        } else {
            Receiver {
                root: place.local,
                deref: false,
                fields: Vec::new(),
            }
        };
        for elem in projection {
            let ProjectionElem::Field(field, _) = elem else {
                return None;
            };
            receiver.fields.push(field.as_usize());
        }
        Some(receiver)
    }

    fn index(&self, operand: &Operand<'_>) -> Option<Local> {
        let local = operand_local(operand)?;
        Some(self.copies.get(&local).copied().unwrap_or(local))
    }

    pub fn statement<'tcx>(&mut self, body: &Body<'tcx>, stmt: &StatementKind<'tcx>) {
        match stmt {
            StatementKind::StorageLive(local) | StatementKind::StorageDead(local) => {
                self.forget(*local)
            }
            StatementKind::Assign(assign) if assign.0.projection.is_empty() => {
                let (dst, value) = &**assign;
                let local = dst.local;
                self.forget(local);
                match value {
                    Rvalue::Ref(_, _, place) => {
                        if let Some(receiver) = self.borrowed_place(body, *place)
                            && receiver.root != local
                        {
                            self.borrows.insert(local, receiver);
                        }
                    }
                    Rvalue::Use(op, _)
                        if matches!(
                            body.local_decls[local].ty.kind(),
                            TyKind::Uint(UintTy::Usize)
                        ) =>
                    {
                        if let Some(source) = self.index(op)
                            && source != local
                        {
                            self.copies.insert(local, source);
                        }
                        if let Some(receiver) = operand_local(op).and_then(|l| self.reads.get(&l)) {
                            self.reads.insert(local, receiver.clone());
                        }
                    }
                    Rvalue::BinaryOp(op, operands) => {
                        let proving_edge = match op {
                            BinOp::Le | BinOp::Lt => Some(true),
                            BinOp::Gt | BinOp::Ge => Some(false),
                            _ => None,
                        };
                        if let Some(edge) = proving_edge
                            && let Some(index) = self.index(&operands.0)
                            && let Some(receiver) =
                                operand_local(&operands.1).and_then(|l| self.reads.get(&l))
                        {
                            self.comparisons
                                .insert(local, (index, receiver.clone(), edge));
                        }
                    }
                    _ => {}
                }
            }
            StatementKind::Nop => {}
            _ => *self = Self::default(),
        }
    }

    fn reads_capacity_bound<'tcx>(tcx: TyCtxt<'tcx>, func: &Operand<'tcx>) -> bool {
        // The resolved Vec::len value is bounded by the same Vec's capacity.
        func.const_fn_def()
            .is_some_and(|(id, _)| items::item(tcx, id).is_method(items::VEC, &["capacity", "len"]))
    }

    pub fn terminator<'tcx>(&mut self, tcx: TyCtxt<'tcx>, term: &TerminatorKind<'tcx>) {
        match term {
            TerminatorKind::Call {
                func, destination, ..
            } if destination.projection.is_empty() && Self::reads_capacity_bound(tcx, func) => {
                self.forget(destination.local);
            }
            TerminatorKind::Goto { .. }
            | TerminatorKind::SwitchInt { .. }
            | TerminatorKind::Return => {}
            _ => *self = Self::default(),
        }
    }

    pub fn call_return<'tcx>(
        &mut self,
        tcx: TyCtxt<'tcx>,
        body: &Body<'tcx>,
        term: &TerminatorKind<'tcx>,
        succ: BasicBlock,
    ) {
        if let TerminatorKind::Call {
            func,
            args,
            destination,
            target: Some(target),
            ..
        } = term
            && succ == *target
            && destination.projection.is_empty()
            && Self::reads_capacity_bound(tcx, func)
            && let Some(local) = args.first().and_then(|arg| operand_local(&arg.node))
            && let Some(receiver) = self.referent(body, local)
        {
            self.reads.insert(destination.local, receiver);
        }
    }

    pub fn comparison_edge(&mut self, comparison: Local, is_true: bool) {
        if let Some((index, receiver, proving_edge)) = self.comparisons.get(&comparison)
            && is_true == *proving_edge
        {
            self.bounds.insert((*index, receiver.clone()));
        }
    }

    pub fn proves(&self, body: &Body<'_>, index: &Operand<'_>, receiver: &Operand<'_>) -> bool {
        self.index(index)
            .zip(operand_local(receiver).and_then(|local| self.referent(body, local)))
            .is_some_and(|bound| self.bounds.contains(&bound))
    }
}
