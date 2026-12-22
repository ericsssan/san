use std::collections::{HashMap, HashSet};

use rustc_middle::mir::{
    BasicBlock, BinOp, Body, Local, Operand, Place, ProjectionElem, Rvalue, StatementKind,
    TerminatorKind, UnOp,
};
use rustc_middle::ty::{TyCtxt, TyKind, UintTy};

use super::transfer::{const_u64, operand_local};
use crate::items;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Receiver {
    root: Local,
    deref: bool,
    fields: Vec<usize>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Bound {
    Local(Local),
    Constant(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Measure {
    Length,
    VecLength,
    Capacity,
}

enum Accessor {
    Read(Measure),
    IsEmpty(Measure),
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Guard {
    value: Bound,
    receiver: Receiver,
    measure: Measure,
    strict: bool,
}

/// Proofs from standard accessors and slice metadata. Unknown calls and indirect
/// writes discard this state because they can reach a receiver or index by alias.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct CollectionBounds {
    borrows: HashMap<Local, Receiver>,
    copies: HashMap<Local, Local>,
    reads: HashMap<Local, (Receiver, Measure)>,
    comparisons: HashMap<Local, (Guard, bool)>,
    bounds: HashSet<Guard>,
}

impl CollectionBounds {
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
            .retain(|key, (receiver, _)| *key != local && receiver.root != local);
        let unaffected =
            |guard: &Guard| guard.value != Bound::Local(local) && guard.receiver.root != local;
        self.comparisons
            .retain(|key, (guard, _)| *key != local && unaffected(guard));
        self.bounds.retain(unaffected);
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

    fn comparison<'tcx>(
        &self,
        op: BinOp,
        lhs: &Operand<'tcx>,
        rhs: &Operand<'tcx>,
    ) -> Option<(Guard, bool)> {
        let read = |operand| operand_local(operand).and_then(|local| self.reads.get(&local));
        let (op, value, receiver, measure) = if let Some((receiver, measure)) = read(rhs) {
            (op, lhs, receiver, *measure)
        } else {
            let (receiver, measure) = read(lhs)?;
            if *measure == Measure::Capacity {
                return None;
            }
            let reversed = match op {
                BinOp::Lt => BinOp::Gt,
                BinOp::Le => BinOp::Ge,
                BinOp::Gt => BinOp::Lt,
                BinOp::Ge => BinOp::Le,
                other => other,
            };
            (reversed, rhs, receiver, Measure::Length)
        };
        let (edge, strict) = match op {
            BinOp::Le => (true, false),
            BinOp::Lt => (true, true),
            BinOp::Gt => (false, false),
            BinOp::Ge => (false, true),
            BinOp::Ne | BinOp::Eq
                if measure != Measure::Capacity && const_u64(value) == Some(0) =>
            {
                let guard = Guard {
                    value: Bound::Constant(1),
                    receiver: receiver.clone(),
                    measure: Measure::Length,
                    strict: false,
                };
                return Some((guard, op == BinOp::Ne));
            }
            _ => return None,
        };
        let (value, measure) = if let Some(index) = self.index(value) {
            (Bound::Local(index), measure)
        } else if measure != Measure::Capacity {
            (Bound::Constant(const_u64(value)?), Measure::Length)
        } else {
            return None;
        };
        Some((
            Guard {
                value,
                receiver: receiver.clone(),
                measure,
                strict,
            },
            edge,
        ))
    }

    pub fn statement<'tcx>(
        &mut self,
        tcx: TyCtxt<'tcx>,
        body: &Body<'tcx>,
        stmt: &StatementKind<'tcx>,
    ) {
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
                    Rvalue::UnaryOp(UnOp::PtrMetadata, operand) => {
                        if let TyKind::Ref(_, pointee, _) = operand.ty(body, tcx).kind()
                            && matches!(pointee.kind(), TyKind::Slice(_) | TyKind::Str)
                            && let Some(receiver) =
                                operand_local(operand).and_then(|l| self.referent(body, l))
                        {
                            self.reads.insert(local, (receiver, Measure::Length));
                        }
                    }
                    Rvalue::BinaryOp(op, operands) => {
                        if let Some(comparison) = self.comparison(*op, &operands.0, &operands.1) {
                            self.comparisons.insert(local, comparison);
                        }
                    }
                    _ => {}
                }
            }
            StatementKind::Nop => {}
            _ => *self = Self::default(),
        }
    }

    fn accessor<'tcx>(tcx: TyCtxt<'tcx>, func: &Operand<'tcx>) -> Option<Accessor> {
        let (id, _) = func.const_fn_def()?;
        let item = items::item(tcx, id);
        if item.is_method(items::VEC, &["capacity"]) {
            return Some(Accessor::Read(Measure::Capacity));
        }
        if !item.name_in(&["len", "is_empty"]) {
            return None;
        }
        let measure = if item.owner_is(items::VEC) {
            Measure::VecLength
        } else if item.owner_in(&[
            items::SLICE,
            items::STR,
            items::STRING,
            "std::collections::VecDeque",
        ]) {
            Measure::Length
        } else {
            return None;
        };
        if item.name_is("len") {
            Some(Accessor::Read(measure))
        } else {
            Some(Accessor::IsEmpty(measure))
        }
    }

    pub fn terminator<'tcx>(&mut self, tcx: TyCtxt<'tcx>, term: &TerminatorKind<'tcx>) {
        match term {
            TerminatorKind::Call {
                func, destination, ..
            } if destination.projection.is_empty() && Self::accessor(tcx, func).is_some() => {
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
            && let Some(accessor) = Self::accessor(tcx, func)
            && let Some(local) = args.first().and_then(|arg| operand_local(&arg.node))
            && let Some(receiver) = self.referent(body, local)
        {
            match accessor {
                Accessor::Read(measure) => {
                    self.reads.insert(destination.local, (receiver, measure));
                }
                Accessor::IsEmpty(measure) => {
                    let guard = Guard {
                        value: Bound::Constant(1),
                        receiver,
                        measure,
                        strict: false,
                    };
                    self.comparisons.insert(destination.local, (guard, false));
                }
            }
        }
    }

    pub fn comparison_edge(&mut self, comparison: Local, is_true: bool) {
        if let Some((guard, proving_edge)) = self.comparisons.get(&comparison)
            && is_true == *proving_edge
        {
            let mut guard = guard.clone();
            if guard.measure == Measure::VecLength {
                guard.measure = Measure::Capacity;
                self.bounds.insert(Guard {
                    strict: false,
                    ..guard.clone()
                });
                guard.measure = Measure::Length;
            }
            self.bounds.insert(guard.clone());
            if guard.strict {
                self.bounds.insert(Guard {
                    strict: false,
                    ..guard
                });
            }
        }
    }

    pub fn proves_capacity(
        &self,
        body: &Body<'_>,
        index: &Operand<'_>,
        receiver: &Operand<'_>,
    ) -> bool {
        self.proves(body, index, receiver, Measure::Capacity, false)
    }

    pub fn proves_length(
        &self,
        body: &Body<'_>,
        index: &Operand<'_>,
        receiver: &Operand<'_>,
        strict: bool,
    ) -> bool {
        self.proves(body, index, receiver, Measure::Length, strict)
    }

    fn proves(
        &self,
        body: &Body<'_>,
        index: &Operand<'_>,
        receiver: &Operand<'_>,
        measure: Measure,
        strict: bool,
    ) -> bool {
        let Some(receiver) = operand_local(receiver).and_then(|local| self.referent(body, local))
        else {
            return false;
        };
        if let Some(index) = self.index(index) {
            return self.bounds.contains(&Guard {
                value: Bound::Local(index),
                receiver,
                measure,
                strict,
            });
        }
        let Some(index) = const_u64(index) else {
            return false;
        };
        self.bounds.iter().any(|guard| {
            if let Bound::Constant(k) = guard.value
                && guard.receiver == receiver
                && guard.measure == measure
            {
                index < k || (index == k && (guard.strict || !strict))
            } else {
                false
            }
        })
    }
}
