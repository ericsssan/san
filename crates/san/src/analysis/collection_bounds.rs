use std::collections::{HashMap, HashSet};

use rustc_middle::mir::{
    BasicBlock, BinOp, Body, Local, Operand, Place, ProjectionElem, Rvalue, StatementKind,
    TerminatorKind, UnOp,
};
use rustc_middle::ty::{TyCtxt, TyKind, TypingEnv, UintTy};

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
    FullView,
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
        // A reference local identifies its current referent until it is
        // overwritten. Unknown origins do not relate separate locals to
        // one another; only a tracked borrow or reference copy can do that.
        Self::is_reference(body, local).then_some(Receiver {
            root: local,
            deref: true,
            fields: Vec::new(),
        })
    }

    fn is_reference(body: &Body<'_>, local: Local) -> bool {
        matches!(body.local_decls[local].ty.kind(), TyKind::Ref(..))
    }

    fn write_projection<'tcx>(&mut self, tcx: TyCtxt<'tcx>, body: &Body<'tcx>, place: Place<'tcx>) {
        let fields: Option<Vec<_>> = place
            .iter_projections()
            .map(
                |(base, elem)| match (base.ty(&body.local_decls, tcx).ty.kind(), elem) {
                    (TyKind::Tuple(_), ProjectionElem::Field(field, _)) => Some(field.as_usize()),
                    (TyKind::Adt(adt, _), ProjectionElem::Field(field, _)) if adt.is_struct() => {
                        Some(field.as_usize())
                    }
                    _ => None,
                },
            )
            .collect();
        let Some(fields) = fields else {
            *self = Self::default();
            return;
        };
        // Direct field writes can replace either an ancestor or a descendant
        // of a tracked place. Distinct struct and tuple fields are disjoint.
        let unaffected = |receiver: &Receiver| {
            receiver.root != place.local
                || !(receiver.fields.starts_with(&fields) || fields.starts_with(&receiver.fields))
        };
        self.borrows.retain(|_, receiver| unaffected(receiver));
        self.reads.retain(|_, (receiver, _)| unaffected(receiver));
        self.comparisons
            .retain(|_, (guard, _)| unaffected(&guard.receiver));
        self.bounds.retain(|guard| unaffected(&guard.receiver));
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
                    Rvalue::Use(op, _) if Self::is_reference(body, local) => {
                        if let Some(receiver) =
                            operand_local(op).and_then(|src| self.referent(body, src))
                            && receiver.root != local
                        {
                            self.borrows.insert(local, receiver);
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
            StatementKind::Assign(assign) => self.write_projection(tcx, body, assign.0),
            StatementKind::Nop => {}
            _ => *self = Self::default(),
        }
    }

    fn preserves_unrelated_facts<'tcx>(
        tcx: TyCtxt<'tcx>,
        body: &Body<'tcx>,
        func: &Operand<'tcx>,
        arg: &Operand<'tcx>,
    ) -> bool {
        let Some((id, _)) = func.const_fn_def() else {
            return false;
        };
        let item = items::item(tcx, id);
        if arg
            .place()
            .is_some_and(|place| !place.projection.is_empty())
        {
            return false;
        }
        if item.name_is("identity") {
            return item.is("std::convert::identity");
        }
        item.name_is("drop")
            && item.is("std::mem::drop")
            && !arg.ty(body, tcx).needs_drop(
                tcx,
                TypingEnv::post_analysis_no_rigid_aliases(tcx, body.source.def_id()),
            )
    }

    fn accessor<'tcx>(
        tcx: TyCtxt<'tcx>,
        body: &Body<'tcx>,
        func: &Operand<'tcx>,
        receiver: Option<&Operand<'tcx>>,
    ) -> Option<Accessor> {
        let (id, _) = func.const_fn_def()?;
        let item = items::item(tcx, id);
        if item.is_method(items::VEC, &["capacity"]) {
            return Some(Accessor::Read(Measure::Capacity));
        }
        if item.name_in(&["deref", "deref_mut"])
            && item.is_any_or_impl(&["std::ops::Deref::deref", "std::ops::DerefMut::deref_mut"])
            && let TyKind::Ref(_, ty, _) = receiver?.ty(body, tcx).kind()
            && (items::ty_matches(tcx, *ty, items::VEC)
                || items::ty_matches(tcx, *ty, items::STRING))
        {
            // These standard Deref implementations expose the full logical
            // length, with no user-defined code in the conversion.
            return Some(Accessor::FullView);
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

    pub fn terminator<'tcx>(
        &mut self,
        tcx: TyCtxt<'tcx>,
        body: &Body<'tcx>,
        term: &TerminatorKind<'tcx>,
    ) {
        match term {
            TerminatorKind::Call {
                func,
                args,
                destination,
                ..
            } if destination.projection.is_empty()
                && Self::accessor(tcx, body, func, args.first().map(|arg| &arg.node)).is_some() =>
            {
                self.forget(destination.local);
            }
            TerminatorKind::Call {
                func,
                args,
                destination,
                ..
            } if destination.projection.is_empty()
                && let [arg] = &**args
                && Self::preserves_unrelated_facts(tcx, body, func, &arg.node) =>
            {
                if let Operand::Move(place) = &arg.node {
                    self.forget(place.local);
                }
                self.forget(destination.local);
            }
            TerminatorKind::Drop { place, .. }
                if place.projection.is_empty()
                    && !place.ty(body, tcx).ty.needs_drop(
                        tcx,
                        TypingEnv::post_analysis_no_rigid_aliases(tcx, body.source.def_id()),
                    ) =>
            {
                self.forget(place.local)
            }
            TerminatorKind::Goto { .. }
            | TerminatorKind::SwitchInt { .. }
            | TerminatorKind::Assert { .. }
            | TerminatorKind::Return => {}
            _ => *self = Self::default(),
        }
    }

    pub fn terminator_edge<'tcx>(
        &mut self,
        tcx: TyCtxt<'tcx>,
        body: &Body<'tcx>,
        term: &TerminatorKind<'tcx>,
        succ: BasicBlock,
    ) {
        if let TerminatorKind::Assert { target, .. } = term
            && *target != succ
        {
            *self = Self::default();
        }
        if let TerminatorKind::Call {
            func,
            args,
            destination,
            target: Some(target),
            ..
        } = term
            && succ == *target
            && destination.projection.is_empty()
            && let Some(arg) = args.first()
            && let Some(accessor) = Self::accessor(tcx, body, func, Some(&arg.node))
            && let Some(local) = operand_local(&arg.node)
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
                Accessor::FullView if receiver.root != destination.local => {
                    self.borrows.insert(destination.local, receiver);
                }
                Accessor::FullView => {}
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
                let min_len = k.saturating_add(u64::from(guard.strict));
                if strict {
                    index < min_len
                } else {
                    index <= min_len
                }
            } else {
                false
            }
        })
    }
}
