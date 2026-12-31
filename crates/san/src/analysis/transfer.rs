use std::collections::{BTreeSet, HashSet};

use rustc_hir::def_id::DefId;
use rustc_middle::mir::{
    AggregateKind, BasicBlock, BinOp, Body, CastKind, InlineAsmOperand, Local, Operand,
    ProjectionElem, Rvalue, Statement, StatementKind, Terminator, TerminatorKind,
};
use rustc_middle::ty::adjustment::PointerCoercion;
use rustc_middle::ty::{Ty, TyCtxt, TyKind, TypingEnv, UintTy};

use crate::analysis::object::{HeapState, InitState, ObjectId};
use crate::analysis::state::BlockState;
use crate::analysis::summary::{apply_fn_summary, SummaryMap};
use crate::analysis::typestate::{ProtocolId, ProtocolState};
use crate::items::{self, Item, ARC, ARC_WEAK, BOX, CSTRING, MANUALLY_DROP, MAYBE_UNINIT, NON_NULL, RC, RC_WEAK, STRING, THREAD, VEC};

/// Object-id namespace for pointers invalidated by a reallocation, kept clear of
/// call-site ids (small `bb.index()` values) and summary ids (`SUMMARY_BASE`).
const REALLOC_BASE: u32 = 0x4000_0000;

pub fn apply_statement<'tcx>(
    state: &mut BlockState,
    tcx: TyCtxt<'tcx>,
    body: &Body<'tcx>,
    stmt: &Statement<'tcx>,
) {
    transfer_statement(state, tcx, body, stmt);
    // The transfer rules record facts without asking whether the local can be
    // written behind the analysis' back.
    if let StatementKind::Assign(assign) = &stmt.kind
        && state.untracked.contains(&assign.0.local)
    {
        keep_type_facts_only(state, tcx, body, assign.0.local);
    }
}

fn keep_type_facts_only<'tcx>(
    state: &mut BlockState,
    tcx: TyCtxt<'tcx>,
    body: &Body<'tcx>,
    local: Local,
) {
    state.forget_value_facts(local);
    enforce_type_facts(state, tcx, local, body.local_decls[local].ty);
}

/// Record `local <= bound`. A bound beyond `u64` is none: a `u128` can exceed
/// `u64::MAX`.
fn record_upper(state: &mut BlockState, local: Local, bound: u128) {
    if let Ok(bound) = u64::try_from(bound) {
        let e = state.const_upper.entry(local).or_insert(u64::MAX);
        *e = (*e).min(bound);
    }
}

/// `local` can now be written without a direct assignment.
fn stop_tracking<'tcx>(state: &mut BlockState, tcx: TyCtxt<'tcx>, body: &Body<'tcx>, local: Local) {
    state.untracked.insert(local);
    state.signed_address_taken.insert(local);
    state.forget_signed_value(local);
    keep_type_facts_only(state, tcx, body, local);
}

fn transfer_statement<'tcx>(
    state: &mut BlockState,
    tcx: TyCtxt<'tcx>,
    body: &Body<'tcx>,
    stmt: &Statement<'tcx>,
) {
    state.collection_bounds.statement(tcx, body, &stmt.kind);
    let assign = match &stmt.kind {
        StatementKind::Assign(assign) => assign,
        StatementKind::StorageLive(local) | StatementKind::StorageDead(local) => {
            state.forget_signed_value(*local);
            return;
        }
        _ => return,
    };
    let (dst, rvalue) = &**assign;

    if let Rvalue::Ref(_, _, place) | Rvalue::RawPtr(_, place) = rvalue
        && place.projection.is_empty()
        && matches!(body.local_decls[place.local].ty.kind(), TyKind::Int(_) | TyKind::Bool)
    {
        state.signed_address_taken.insert(place.local);
        state.forget_signed_value(place.local);
    }
    if dst.projection.is_empty() {
        state.forget_signed_value(dst.local);
        state.stale_results.remove(&dst.local);
    }

    // A mutable borrow or a raw address (a `*const` can be cast to `*mut`)
    // lets the local be written later without being assigned.
    let written_later = match rvalue {
        Rvalue::Ref(_, kind, place) if kind.mutability().is_mut() => Some(place),
        Rvalue::Reborrow(_, mutability, place) if mutability.is_mut() => Some(place),
        Rvalue::RawPtr(_, place) => Some(place),
        _ => None,
    };
    if let Some(place) = written_later
        && !place.is_indirect()
    {
        stop_tracking(state, tcx, body, place.local);
    }

    // Any write to (a projection rooted at) a local breaks owner-aliases to it:
    // the field the alias referred to may have just been reassigned. This is the
    // path-sensitive guard that keeps the *correct* realloc path (which stores a
    // fresh buffer into `self.data` before freeing the old one) from being
    // flagged, while the buggy fall-through path (no such store) stays flagged.
    state.invalidate_owner(dst.local);

    // A projected write can replace a collection behind a reference or
    // stored inside an aggregate.
    if !dst.projection.is_empty() {
        state.forget_collection_facts_through(dst.local);
        if dst.is_indirect() {
            state.forget_initialization_through(dst.local);
        }
        let write_targets = collection_write_targets(state, tcx, body, rvalue);
        if !write_targets.is_empty() {
            // Field and index paths share a local key. Keep the old
            // candidates because other fields may still hold them.
            if dst.projection.iter().any(|elem| matches!(elem, ProjectionElem::Deref)) {
                let mut destinations =
                    state.collection_write_targets.get(&dst.local).cloned().unwrap_or_default();
                destinations.insert(state.deref_base(dst.local));
                for local in destinations {
                    state.collection_write_targets.entry(local).or_default().extend(&write_targets);
                }
            }
            state.collection_write_targets.entry(dst.local).or_default().extend(write_targets);
        }
    }

    // Store into projection (field/deref) → handle tracked source locals carefully.
    // Exception: field writes to the return place (`_0.field = ...`, no Deref) are
    // common in optimized MIR for Clone-style bodies. Propagate the source's
    // points_to into _0 so summary extraction sees SUMMARY_BASE objects there.
    if !dst.projection.is_empty() {
        // A write to a field changes the local's value too.
        if !dst.is_indirect() {
            keep_type_facts_only(state, tcx, body, dst.local);
        }
        let is_return_place = dst.local.as_usize() == 0;
        let has_deref = dst.projection.iter().any(|e| matches!(e, ProjectionElem::Deref));
        if is_return_place && !has_deref {
            if let Some(src_local) = rvalue_local(rvalue) {
                if let Some(objs) = state.points_to.get(&src_local).cloned() {
                    if !objs.is_empty() {
                        state.points_to.entry(Local::from_usize(0))
                            .or_default()
                            .extend(objs);
                    }
                }
            }
        } else if let Some(src) = rvalue_local(rvalue) {
            // For simple field writes (at most one leading Deref + field projections),
            // preserve raw-pointer ownership in field_owned keyed by (base, field_idx)
            // so a later field read can restore tracking. This bridges the intra-function
            // struct-field freed_kind gap: `self.ptr = raw; ...; from_raw(self.ptr)` fires.
            if let Some(field_idx) = last_simple_field_idx(dst.projection.as_ref()) {
                let key = (dst.local, field_idx);
                // Overwrite the old field entry (new value assigned to this field).
                if let Some(objs) = state.points_to.remove(&src) {
                    if !objs.is_empty() {
                        state.field_owned.insert(key, objs);
                    } else {
                        state.field_owned.remove(&key);
                    }
                } else {
                    // Source is untracked — clear any stale field entry.
                    state.field_owned.remove(&key);
                }
                // Still clear protocol/alias tracking on the source local.
                state.local_proto.remove(&src);
                state.owner_alias.remove(&src);
            } else {
                state.escape_local(src);
            }
        }
        // Track union field writes: record which field is active regardless of
        // whether the rvalue is a local (constants like `u.a = 5` are common too).
        if let Some((union_local, field_idx)) = direct_union_field_access(*dst, body, tcx) {
            state.active_variant.insert(union_local, field_idx);
        }
        // MaybeUninit sub-field tracking: (*mu_ptr).field_i = val where mu_ptr ∈ mu_raw_ptr.
        // When every field of the inner struct type has been written, upgrade init to Initialized.
        if let Some(field_i) = last_simple_field_idx(dst.projection.as_ref()) {
            if let Some(&mu_local) = state.mu_raw_ptr.get(&dst.local) {
                let ptr_ty = body.local_decls[dst.local].ty;
                if let TyKind::RawPtr(pointee_ty, _) = ptr_ty.kind() {
                    if let TyKind::Adt(adt_def, _) = pointee_ty.kind() {
                        if adt_def.is_struct() {
                            let n_fields = adt_def.non_enum_variant().fields.len();
                            if n_fields > 0 {
                                let written = state.mu_field_inits.entry(mu_local).or_default();
                                written.insert(field_i);
                                if written.len() >= n_fields {
                                    state.init.insert(mu_local, InitState::Initialized);
                                }
                            }
                        }
                    }
                }
            }
        }
        return;
    }

    let dst_local = dst.local;
    update_owner_alias(state, body, dst_local, rvalue);
    update_fn_ptr_target(state, dst_local, rvalue);

    let mutable_borrow = match rvalue {
        Rvalue::Ref(_, kind, place) if kind.mutability().is_mut() => Some(place),
        Rvalue::RawPtr(kind, place) if kind.to_mutbl_lossy().is_mut() => Some(place),
        _ => None,
    };
    let write_targets = collection_write_targets(state, tcx, body, rvalue);
    state.collection_write_targets.remove(&dst_local);
    if !write_targets.is_empty() {
        state.collection_write_targets.insert(dst_local, write_targets);
    }

    // Reassigning `dst` invalidates any spare-capacity fact keyed on it (and any
    // proof that the collection it named has spare capacity). The specific
    // handlers below re-establish `ref_base`/`len_of`/`cap_of`/spare facts.
    state.ref_base.remove(&dst_local);
    state.forget_collection_facts(dst_local);
    // value-range clears
    state.nonzero.remove(&dst_local);
    state.nonzero_if_true.remove(&dst_local);
    state.nonzero_if_false.remove(&dst_local);
    state.finite.remove(&dst_local);
    state.finite_if_true.remove(&dst_local);
    state.nan_if_true.remove(&dst_local);
    state.const_upper.remove(&dst_local);
    state.const_lower.remove(&dst_local);
    state.const_lt.remove(&dst_local);
    state.const_le.remove(&dst_local);
    state.const_gt.remove(&dst_local);
    state.const_ge.remove(&dst_local);
    state.fd_origin.remove(&dst_local);
    state.fd_consumed.remove(&dst_local);
    state.array_components.remove(&dst_local);
    state.ne_pair_if_true.remove(&dst_local);
    state.eq_pair_if_true.remove(&dst_local);
    state.keys_are_ne.retain(|&(a, b)| a != dst_local && b != dst_local);
    state.eq_locals.retain(|&(a, b)| a != dst_local && b != dst_local);
    state.cast_origin.remove(&dst_local);
    state.const_ptr_cast.remove(&dst_local);
    state.mul_overflow.remove(&dst_local);
    state.layout_overflow.remove(&dst_local);
    state.active_variant.remove(&dst_local);
    state.mu_raw_ptr.remove(&dst_local);
    state.mu_field_inits.remove(&dst_local);
    // When the struct base local is reassigned, any field-ownership we tracked for
    // it is now stale (a different value lives in that local).
    state.clear_field_owned_for(dst_local);
    state.forget_derived_from(dst_local);

    // `dst = &base` or `dst = &(*base)` (reborrow): attribute `dst` back to the
    // borrowed collection so a `len()`/`capacity()` call whose receiver is this
    // temporary can be linked to the underlying collection.
    if let Rvalue::Ref(_, _, place) = rvalue {
        if place.projection.is_empty()
            || matches!(place.projection.as_ref(), [ProjectionElem::Deref])
        {
            state.ref_base.insert(dst_local, place.local);
        }
    }

    // A mutable borrow of a FIELD of a collection (`reset(&mut s.len)`) can
    // change its length behind the analysis' back: nothing ties the borrow
    // back to `s` when it is later passed to a call, so forget `s`'s length
    // facts here. Whole-collection `&mut v` borrows are handled where they are
    // used (the call-argument loop and closure captures below), so that the
    // receiver borrow of `v.get_unchecked_mut(0)` itself does not drop them.
    if let Some(place) = mutable_borrow
        && place.projection.iter().any(|p| matches!(p, ProjectionElem::Field(..)))
    {
        state.forget_collection_facts_through(place.local);
    }

    // A closure capturing a collection by mutable reference (`|| v.clear()`)
    // may mutate it whenever the closure is called, which the analysis cannot
    // see; forget the collection's length facts when the closure is built.
    if let Rvalue::Aggregate(kind, operands) = rvalue
        && matches!(**kind, AggregateKind::Closure(..) | AggregateKind::Coroutine(..) | AggregateKind::CoroutineClosure(..))
    {
        for op in operands.iter() {
            if let Operand::Copy(p) | Operand::Move(p) = op
                && let TyKind::Ref(_, _, m) | TyKind::RawPtr(_, m) = p.ty(body, tcx).ty.kind()
                && m.is_mut()
            {
                state.forget_collection_facts_through(p.local);
                state.forget_initialization_through(p.local);
            }
        }
    }

    // Propagate a spare/full-capacity proof through a plain move/copy of the
    // collection local (e.g. `_8 = move _1` before `_1.into_inner_unchecked()`).
    // For a move the source is consumed, so the proof transfers; for a copy both
    // refer to the same collection state, so it is shared.
    if let Rvalue::Use(Operand::Move(src) | Operand::Copy(src), _) = rvalue {
        if src.projection.is_empty() {
            let is_move = matches!(rvalue, Rvalue::Use(Operand::Move(_), _));
            macro_rules! propagate_set {
                ($field:ident) => {
                    if state.$field.contains(&src.local) {
                        state.$field.insert(dst_local);
                        if is_move { state.$field.remove(&src.local); }
                    }
                };
            }
            macro_rules! propagate_map_u64 {
                ($field:ident) => {
                    if let Some(v) = state.$field.get(&src.local).copied() {
                        state.$field.insert(dst_local, v);
                        if is_move { state.$field.remove(&src.local); }
                    }
                };
            }
            propagate_set!(has_spare);
            propagate_set!(is_full);
            propagate_set!(nonempty);
            propagate_set!(nonzero);
            propagate_set!(finite);
            propagate_set!(fd_origin);
            propagate_set!(fd_consumed);
            propagate_set!(mul_overflow);
            propagate_set!(layout_overflow);
            // Propagate active_variant through union moves/copies.
            if let Some(&field_idx) = state.active_variant.get(&src.local) {
                state.active_variant.insert(dst_local, field_idx);
                if is_move { state.active_variant.remove(&src.local); }
            } else {
                state.active_variant.remove(&dst_local);
            }
            // Propagate mu_raw_ptr: if src is a MaybeUninit raw ptr, dst inherits the target.
            if let Some(&mu_local) = state.mu_raw_ptr.get(&src.local) {
                state.mu_raw_ptr.insert(dst_local, mu_local);
                if is_move { state.mu_raw_ptr.remove(&src.local); }
            } else {
                state.mu_raw_ptr.remove(&dst_local);
            }
            // Propagate mu_field_inits: the MaybeUninit local itself moves.
            if let Some(fields) = state.mu_field_inits.get(&src.local).cloned() {
                state.mu_field_inits.insert(dst_local, fields);
                if is_move { state.mu_field_inits.remove(&src.local); }
            } else {
                state.mu_field_inits.remove(&dst_local);
            }
            // Propagate cast_origin: if src was itself a cast, dst inherits that origin.
            if let Some(&orig) = state.cast_origin.get(&src.local) {
                state.cast_origin.insert(dst_local, orig);
                if is_move { state.cast_origin.remove(&src.local); }
            }
            if state.stale_results.contains(&src.local) {
                state.stale_results.insert(dst_local);
            }
            if let Some(comps) = state.array_components.get(&src.local).cloned() {
                state.array_components.insert(dst_local, comps);
                if is_move { state.array_components.remove(&src.local); }
            }
            propagate_map_u64!(const_upper);
            propagate_map_u64!(const_lower);
            if !state.signed_address_taken.contains(&dst_local) {
                if let Some(&range) = state.signed_ranges.get(&src.local) {
                    state.signed_ranges.insert(dst_local, range);
                }
                if let Some(&comparison) = state.signed_comparisons.get(&src.local) {
                    state.signed_comparisons.insert(dst_local, comparison);
                }
            }
        }
    }

    // A slice length via `PtrMetadata` of a slice reference is the length of the
    // underlying collection. (Types that deref to a slice, like `heapless::Vec`,
    // lower `.len()` to `PtrMetadata` of the deref'd slice rather than an
    // inherent `::len` call.) Attribute it to the base collection so a following
    // `len < capacity` comparison links up.
    if let Rvalue::UnaryOp(rustc_middle::mir::UnOp::PtrMetadata, op) = rvalue {
        if let Some(l) = operand_local(op) {
            state.len_of.insert(dst_local, state.deref_base(l));
        }
    }

    match rvalue {
        // Rvalue::Use gained a second field (WithRetag) in this nightly.
        Rvalue::Use(Operand::Move(src), _) if src.projection.is_empty() => {
            // Move: transfer tracking from src to dst, clearing src.
            let src_local = src.local;
            let objs = state.points_to.remove(&src_local).unwrap_or_default();
            let protos = state.local_proto.remove(&src_local).unwrap_or_default();
            // Indirect write (*ptr = val, or (*self).field = val): the source value
            // is being stored into memory we can't track via the base local. Escape
            // the raw-owned objects rather than propagating them to dst_local (which
            // would be the pointer base, not the actual target location).
            let has_deref = dst.projection.iter().any(|e| matches!(e, ProjectionElem::Deref));
            if !dst.projection.is_empty() && has_deref {
                for id in &objs {
                    let current = state.heap.get(id).copied();
                    if !matches!(current, Some(HeapState::Reconstituted) | Some(HeapState::MaybeFreed)) {
                        state.heap.insert(*id, HeapState::Escaped);
                    }
                }
                state.points_to.remove(&dst_local);
            } else if !objs.is_empty() {
                state.points_to.insert(dst_local, objs);
            } else {
                state.points_to.remove(&dst_local);
            }
            if !protos.is_empty() {
                state.local_proto.insert(dst_local, protos);
            } else {
                state.local_proto.remove(&dst_local);
            }
            // Transfer init state: move src → dst, clear src.
            if let Some(init) = state.init.remove(&src_local) {
                state.init.insert(dst_local, init);
            } else {
                state.init.remove(&dst_local);
            }
            // Transfer buf_written: move src → dst, clear src.
            if state.buf_written.remove(&src_local) {
                state.buf_written.insert(dst_local);
            } else {
                state.buf_written.remove(&dst_local);
            }
            // Transfer lt_facts: move src → dst, clear src.
            if let Some(v) = state.lt_facts.remove(&src_local) {
                state.lt_facts.insert(dst_local, v);
            } else {
                state.lt_facts.remove(&dst_local);
            }
            // Transfer ge_facts: move src → dst, clear src.
            if let Some(v) = state.ge_facts.remove(&src_local) {
                state.ge_facts.insert(dst_local, v);
            } else {
                state.ge_facts.remove(&dst_local);
            }
            // Transfer le_facts: move src → dst, clear src.
            if let Some(v) = state.le_facts.remove(&src_local) {
                state.le_facts.insert(dst_local, v);
            } else {
                state.le_facts.remove(&dst_local);
            }
            // Transfer gt_facts: move src → dst, clear src.
            if let Some(v) = state.gt_facts.remove(&src_local) {
                state.gt_facts.insert(dst_local, v);
            } else {
                state.gt_facts.remove(&dst_local);
            }
            // Transfer bounded: move src → dst, clear src.
            if state.bounded.remove(&src_local) {
                state.bounded.insert(dst_local);
            } else {
                state.bounded.remove(&dst_local);
            }
            // Transfer bounded_or_eq: move src → dst, clear src.
            if state.bounded_or_eq.remove(&src_local) {
                state.bounded_or_eq.insert(dst_local);
            } else {
                state.bounded_or_eq.remove(&dst_local);
            }
            // Transfer const_ptr_cast: move src → dst, clear src.
            if state.const_ptr_cast.remove(&src_local) {
                state.const_ptr_cast.insert(dst_local);
            } else {
                state.const_ptr_cast.remove(&dst_local);
            }
        }
        Rvalue::Use(Operand::Copy(src), _) if src.projection.is_empty() => {
            // Copy: alias — dst points to the same objects as src.
            // For indirect writes (*ptr = copy val), the value is stored into external
            // memory — escape any raw-owned objects tracked on src.
            let src_local = src.local;
            let has_deref = dst.projection.iter().any(|e| matches!(e, ProjectionElem::Deref));
            if !dst.projection.is_empty() && has_deref {
                if let Some(objs) = state.points_to.get(&src_local) {
                    for id in objs.iter().copied().collect::<Vec<_>>() {
                        let current = state.heap.get(&id).copied();
                        if !matches!(current, Some(HeapState::Reconstituted) | Some(HeapState::MaybeFreed)) {
                            state.heap.insert(id, HeapState::Escaped);
                        }
                    }
                }
                state.points_to.remove(&dst_local);
            } else if let Some(objs) = state.points_to.get(&src_local).cloned() {
                state.points_to.insert(dst_local, objs);
            } else {
                state.points_to.remove(&dst_local);
            }
            if let Some(protos) = state.local_proto.get(&src_local).cloned() {
                state.local_proto.insert(dst_local, protos);
            } else {
                state.local_proto.remove(&dst_local);
            }
            // Copy init state: dst gets the same state as src.
            if let Some(init) = state.init.get(&src_local).cloned() {
                state.init.insert(dst_local, init);
            } else {
                state.init.remove(&dst_local);
            }
            // Copy buf_written: dst is written if src was written.
            if state.buf_written.contains(&src_local) {
                state.buf_written.insert(dst_local);
            } else {
                state.buf_written.remove(&dst_local);
            }
            // Copy lt_facts: dst gets the same fact as src.
            if let Some(v) = state.lt_facts.get(&src_local).copied() {
                state.lt_facts.insert(dst_local, v);
            } else {
                state.lt_facts.remove(&dst_local);
            }
            // Copy ge_facts: dst gets the same fact as src.
            if let Some(v) = state.ge_facts.get(&src_local).copied() {
                state.ge_facts.insert(dst_local, v);
            } else {
                state.ge_facts.remove(&dst_local);
            }
            // Copy le_facts: dst gets the same fact as src.
            if let Some(v) = state.le_facts.get(&src_local).copied() {
                state.le_facts.insert(dst_local, v);
            } else {
                state.le_facts.remove(&dst_local);
            }
            // Copy gt_facts: dst gets the same fact as src.
            if let Some(v) = state.gt_facts.get(&src_local).copied() {
                state.gt_facts.insert(dst_local, v);
            } else {
                state.gt_facts.remove(&dst_local);
            }
            // Copy bounded: dst is bounded if src was bounded.
            if state.bounded.contains(&src_local) {
                state.bounded.insert(dst_local);
            } else {
                state.bounded.remove(&dst_local);
            }
            // Copy bounded_or_eq: dst is bounded_or_eq if src was.
            if state.bounded_or_eq.contains(&src_local) {
                state.bounded_or_eq.insert(dst_local);
            } else {
                state.bounded_or_eq.remove(&dst_local);
            }
            // Copy const_ptr_cast: alias inherits the const-origin taint.
            if state.const_ptr_cast.contains(&src_local) {
                state.const_ptr_cast.insert(dst_local);
            } else {
                state.const_ptr_cast.remove(&dst_local);
            }
        }
        // Field read: `dst = src.field` (or `dst = src.0` for tuples). dst.projection
        // is empty (guaranteed by the early return above); src has non-Deref projections.
        // Propagate the base local's points_to so that `from_raw(w.ptr)` can reconstitute
        // an object tracked on `w` — otherwise the field copy loses the tracking and
        // the object stays RawOwned at the function's Return, triggering a spurious leak.
        //
        // Also covers `dst = (*ref_to_struct).field` — a single leading Deref followed
        // by field projections only (no nested Deref).  This lets Clone::clone propagate
        // the caller's raw-pointer tracking through `self.field` reads so that the clone
        // summary captures `returns_ptr_of_param`, enabling double-free detection when
        // both original and clone are consumed via Box::from_raw in the same body.
        Rvalue::Use(Operand::Copy(src) | Operand::Move(src), _)
            if !src.projection.is_empty()
                && {
                    let mut proj = src.projection.iter();
                    // Allow an optional single leading Deref (reference through &T),
                    // then require all remaining elements to be non-Deref field/index.
                    if matches!(proj.next(), Some(ProjectionElem::Deref)) {
                        proj.all(|e| !matches!(e, ProjectionElem::Deref))
                    } else {
                        // No Deref at all — already handled; allow if no Deref anywhere.
                        src.projection.iter().all(|e| !matches!(e, ProjectionElem::Deref))
                    }
                } =>
        {
            let src_base = src.local;
            if let Some(objs) = state.points_to.get(&src_base).cloned() {
                // Base struct local already carries aggregate tracking (e.g. from
                // Aggregate construction). Propagate to field read destination.
                state.points_to.insert(dst_local, objs);
            } else if let Some(field_idx) = last_simple_field_idx(src.projection.as_ref()) {
                // Field-owned tracking: restore objects stored into this specific field.
                // This is the read side of the field_owned domain — it lets freed_kind
                // see that a field-stored pointer was later freed (intra-function UAF).
                if let Some(objs) = state.field_owned.get(&(src_base, field_idx)).cloned() {
                    state.points_to.insert(dst_local, objs);
                } else {
                    state.points_to.remove(&dst_local);
                }
            } else {
                state.points_to.remove(&dst_local);
            }
            state.local_proto.remove(&dst_local);
            state.init.remove(&dst_local);
            state.buf_written.remove(&dst_local);
            state.lt_facts.remove(&dst_local);
            state.ge_facts.remove(&dst_local);
            state.le_facts.remove(&dst_local);
            state.gt_facts.remove(&dst_local);
            state.bounded.remove(&dst_local);
            state.bounded_or_eq.remove(&dst_local);
            // Propagate mul_overflow through field reads. This is needed for the
            // CheckedBinaryOp pattern: `_tuple = CheckedMul(n, 8)` sets mul_overflow
            // on the tuple; `_size = copy _tuple.0` extracts the value — we propagate
            // so the checker sees mul_overflow on the actual size local.
            if state.mul_overflow.contains(&src_base) {
                state.mul_overflow.insert(dst_local);
            } else {
                state.mul_overflow.remove(&dst_local);
            }
            // Same pattern for the value bound: `MulWithOverflow`/`AddWithOverflow`
            // record the result's const_upper on the tuple; field 0 is the value.
            if let [ProjectionElem::Field(f, _)] = src.projection.as_ref()
                && f.as_u32() == 0
                && let Some(&ub) = state.const_upper.get(&src_base)
            {
                state.const_upper.insert(dst_local, ub);
            }
        }
        // Reference / raw-pointer creation (`_ref = &_struct` or `_ptr = &raw const (*ref)`)
        // where the base local carries raw-pointer tracking. Propagate points_to so that
        // call arguments built from these rvalues (e.g. `ptr::read(&original)`,
        // Clone's `&self`) carry the struct's allocation tracking into the callee.
        Rvalue::Ref(_, _, place) if place.projection.is_empty() => {
            if let Some(objs) = state.points_to.get(&place.local).cloned() {
                if !objs.is_empty() {
                    state.points_to.insert(dst_local, objs);
                } else {
                    state.points_to.remove(&dst_local);
                }
            } else {
                state.points_to.remove(&dst_local);
            }
            state.local_proto.remove(&dst_local);
            state.init.remove(&dst_local);
            state.buf_written.remove(&dst_local);
            state.lt_facts.remove(&dst_local);
            state.ge_facts.remove(&dst_local);
            state.le_facts.remove(&dst_local);
            state.gt_facts.remove(&dst_local);
            state.bounded.remove(&dst_local);
            state.bounded_or_eq.remove(&dst_local);
        }
        // `&raw const (*ref_local)` / `&raw mut (*ref_local)` — a raw-pointer address-of with
        // a single leading Deref (common in ptr::read call sites and FFI glue).
        // The result points to the same allocation as the base reference.
        Rvalue::RawPtr(_, place)
            if matches!(place.projection.as_ref(), [ProjectionElem::Deref]) =>
        {
            if let Some(objs) = state.points_to.get(&place.local).cloned() {
                if !objs.is_empty() {
                    state.points_to.insert(dst_local, objs);
                } else {
                    state.points_to.remove(&dst_local);
                }
            } else {
                state.points_to.remove(&dst_local);
            }
            state.local_proto.remove(&dst_local);
            state.init.remove(&dst_local);
            state.buf_written.remove(&dst_local);
            state.lt_facts.remove(&dst_local);
            state.ge_facts.remove(&dst_local);
            state.le_facts.remove(&dst_local);
            state.gt_facts.remove(&dst_local);
            state.bounded.remove(&dst_local);
            state.bounded_or_eq.remove(&dst_local);
        }
        // `&raw const local` — direct raw address-of without Deref (no-projection case).
        Rvalue::RawPtr(_, place) if place.projection.is_empty() => {
            if let Some(objs) = state.points_to.get(&place.local).cloned() {
                if !objs.is_empty() {
                    state.points_to.insert(dst_local, objs);
                } else {
                    state.points_to.remove(&dst_local);
                }
            } else {
                state.points_to.remove(&dst_local);
            }
            state.local_proto.remove(&dst_local);
            state.init.remove(&dst_local);
            state.buf_written.remove(&dst_local);
            state.lt_facts.remove(&dst_local);
            state.ge_facts.remove(&dst_local);
            state.le_facts.remove(&dst_local);
            state.gt_facts.remove(&dst_local);
            state.bounded.remove(&dst_local);
            state.bounded_or_eq.remove(&dst_local);
        }
        // Aggregate struct/tuple/enum construction: if any operand carries raw-pointer
        // ownership tracking, propagate it to the aggregate so that returning a struct
        // wrapping an `into_raw` pointer is not falsely reported as a leak. For example,
        // `Box::into_raw(b).cast()` stored in a `NonNull` field and returned as part of
        // `RawTask { ptr: nonull }` must show the owned object in the return value.
        Rvalue::Aggregate(kind, operands) => {
            let agg_objs: std::collections::BTreeSet<_> = operands
                .iter()
                .filter_map(|op| match op {
                    Operand::Copy(p) | Operand::Move(p) if p.projection.is_empty() => {
                        state.points_to.get(&p.local)
                    }
                    _ => None,
                })
                .flat_map(|objs| objs.iter().copied())
                .collect();
            if !agg_objs.is_empty() {
                state.points_to.insert(dst_local, agg_objs);
            } else {
                state.points_to.remove(&dst_local);
            }
            state.local_proto.remove(&dst_local);
            state.init.remove(&dst_local);
            state.buf_written.remove(&dst_local);
            state.lt_facts.remove(&dst_local);
            state.ge_facts.remove(&dst_local);
            state.le_facts.remove(&dst_local);
            state.gt_facts.remove(&dst_local);
            state.bounded.remove(&dst_local);
            state.bounded_or_eq.remove(&dst_local);
            // Multi-dimensional index decomposition: record component locals for
            // array/tuple aggregates (e.g. `[i, j]` or `(i, j)`) so ndarray/simd
            // checkers can verify each scalar component against `bounded`.
            // Only record when ALL operands are projection-free locals — if any
            // component is a constant or projected place, leave it as unknown.
            // Union aggregate init: `MyUnion { field_a: val }` — track which field
            // is being initialized so reads of other fields are flagged.
            if let AggregateKind::Adt(def_id, _, _, _, Some(active_field)) = &**kind {
                // Suppress stdlib unions (MaybeUninit, ManuallyDrop, etc.).
                let krate = tcx.crate_name(def_id.krate);
                if !matches!(krate.as_str(), "core" | "alloc" | "std") {
                    state.active_variant.insert(dst_local, active_field.as_u32());
                }
            }
            if matches!(**kind, AggregateKind::Array(_) | AggregateKind::Tuple) {
                let components: Option<Vec<Local>> = operands
                    .iter()
                    .map(|op| match op {
                        Operand::Move(p) | Operand::Copy(p) if p.projection.is_empty() => {
                            Some(p.local)
                        }
                        _ => None,
                    })
                    .collect();
                if let Some(comps) = components {
                    if !comps.is_empty() {
                        state.array_components.insert(dst_local, comps);
                    }
                }
            }
        }
        // Pointer-identity casts (PtrToPtr, Transmute) preserve the allocation
        // the pointer refers into — dst points to the same objects as src. This
        // matters for stale-pointer detection: after a realloc, a *mut T → *const T
        // cast of the stale pointer must still carry the MaybeFreed state.
        // Also tracks *const T → *mut T "cast-away-const" for mutation detection.
        Rvalue::Cast(
            CastKind::PtrToPtr | CastKind::Transmute,
            Operand::Copy(src) | Operand::Move(src),
            dst_ptr_ty,
        ) if src.projection.is_empty() => {
            let src_local = src.local;
            if let Some(objs) = state.points_to.get(&src_local).cloned() {
                state.points_to.insert(dst_local, objs);
            } else {
                state.points_to.remove(&dst_local);
            }
            // Track cast-away-const: *const T → *mut T or const-derived → *mut T.
            let src_ty = body.local_decls[src_local].ty;
            let dst_is_mut_ptr = matches!(dst_ptr_ty.kind(),
                TyKind::RawPtr(_, rustc_middle::ty::Mutability::Mut));
            let src_is_const_ptr = matches!(src_ty.kind(),
                TyKind::RawPtr(_, rustc_middle::ty::Mutability::Not));
            if dst_is_mut_ptr && (src_is_const_ptr || state.const_ptr_cast.contains(&src_local)) {
                state.const_ptr_cast.insert(dst_local);
            }
            // Clear other non-pointer facts.
            state.local_proto.remove(&dst_local);
            state.init.remove(&dst_local);
            state.buf_written.remove(&dst_local);
            state.lt_facts.remove(&dst_local);
            state.ge_facts.remove(&dst_local);
            state.le_facts.remove(&dst_local);
            state.gt_facts.remove(&dst_local);
            state.bounded.remove(&dst_local);
            state.bounded_or_eq.remove(&dst_local);
        }
        // Integer casts give the destination its type bound and may preserve
        // nonzero or numeric equality.
        Rvalue::Cast(
            CastKind::IntToInt,
            Operand::Copy(src) | Operand::Move(src),
            cast_dst_ty,
        ) if src.projection.is_empty() => {
            let src_local = src.local;
            let src_ty = body.local_decls[src_local].ty;
            let dst_ty = *cast_dst_ty;
            if let Some(max_val) = uint_type_max(dst_ty) {
                let e = state.const_upper.entry(dst_local).or_insert(u64::MAX);
                *e = (*e).min(max_val);
            }
            let typing_env = TypingEnv::post_analysis_no_rigid_aliases(tcx, body.source.def_id());
            let bits = |ty| tcx.layout_of(typing_env.as_query_input(ty)).ok().map(|l| l.size.bits());
            if let Some((from, to)) = bits(src_ty).zip(bits(dst_ty)) {
                // Keeping all bits preserves nonzero even when the sign changes.
                if from <= to && state.nonzero.contains(&src_local) {
                    state.nonzero.insert(dst_local);
                }
                if integer_cast_preserves_value(state, src_local, src_ty, dst_ty, from, to) {
                    state.cast_origin.insert(dst_local, src_local);
                }
            }
            // A signed upper bound alone allows negatives, which may become
            // large unsigned values after casting.
            if !src_ty.is_signed()
                && let Some(&src_ub) = state.const_upper.get(&src_local)
            {
                let e = state.const_upper.entry(dst_local).or_insert(u64::MAX);
                *e = (*e).min(src_ub);
            }
        }
        Rvalue::Cast(
            CastKind::IntToFloat | CastKind::FloatToInt | CastKind::FloatToFloat,
            Operand::Copy(src) | Operand::Move(src),
            _,
        ) if src.projection.is_empty() => {}
        Rvalue::BinaryOp(op, operands) => {
            record_signed_comparison(state, body, dst_local, *op, &operands.0, &operands.1);
            let (op1, op2) = operands.as_ref();
            // For Offset/Add/Sub, the result points into the same allocation as the
            // source pointer — propagate the stale/freed state of the pointer operand.
            if matches!(op, BinOp::Offset | BinOp::Add | BinOp::Sub) {
                let ptr_objs = [operands.0.place(), operands.1.place()]
                    .into_iter()
                    .flatten()
                    .filter(|p| p.projection.is_empty())
                    .find_map(|p| state.points_to.get(&p.local).cloned());
                if let Some(objs) = ptr_objs {
                    state.points_to.insert(dst_local, objs);
                } else {
                    state.points_to.remove(&dst_local);
                }
            } else {
                state.points_to.remove(&dst_local);
            }
            state.local_proto.remove(&dst_local);
            state.init.remove(&dst_local);
            state.buf_written.remove(&dst_local);
            state.bounded.remove(&dst_local);
            state.bounded_or_eq.remove(&dst_local);
            match op {
                BinOp::Lt => {
                    if let Some(lhs) = operand_local(op1) {
                        state.lt_facts.insert(dst_local, lhs);
                        // Collection-specific: record (idx, coll) when rhs is a len() result.
                        if let Some(rhs) = operand_local(op2) {
                            let coll = state.len_of.get(&rhs).or_else(|| {
                                // len_of is also keyed on the ref_base chain
                                state.ref_base.get(&rhs).and_then(|b| state.len_of.get(b))
                            }).copied();
                            if let Some(coll) = coll {
                                state.lt_for.insert(dst_local, (lhs, coll));
                            } else {
                                state.lt_for.remove(&dst_local);
                            }
                        } else {
                            state.lt_for.remove(&dst_local);
                        }
                    } else {
                        state.lt_facts.remove(&dst_local);
                        state.lt_for.remove(&dst_local);
                    }
                    state.ge_facts.remove(&dst_local);
                    state.le_facts.remove(&dst_local);
                    state.gt_facts.remove(&dst_local);
                    // `Lt(len(C), cap(C))` true ⟹ C has spare capacity.
                    record_spare(state, dst_local, op1, op2, true, false);
                    // `Lt(local, const_k)` → const_lt; `Lt(const_k, local)` → const_gt.
                    if let (Some(l), Some(k)) = (operand_local(op1), const_order_bound(op2)) {
                        state.const_lt.insert(dst_local, (l, k));
                    }
                    if let (Some(k), Some(l)) = (const_order_bound(op1), operand_local(op2)) {
                        state.const_gt.insert(dst_local, (l, k));
                        if k == 0 { state.nonzero_if_true.insert(dst_local, l); }
                    }
                }
                BinOp::Ge => {
                    if let Some(lhs) = operand_local(op1) {
                        state.ge_facts.insert(dst_local, lhs);
                    } else {
                        state.ge_facts.remove(&dst_local);
                    }
                    state.lt_facts.remove(&dst_local);
                    state.le_facts.remove(&dst_local);
                    state.gt_facts.remove(&dst_local);
                    // `!(len(C) >= cap(C))` ⟹ len < cap ⟹ spare on the FALSE edge.
                    record_spare(state, dst_local, op1, op2, false, false);
                    // `Ge(local, const_k)` → const_ge; `Ge(const_k, local)` → const_le.
                    if let (Some(l), Some(k)) = (operand_local(op1), const_order_bound(op2)) {
                        state.const_ge.insert(dst_local, (l, k));
                        if k >= 1 { state.nonzero_if_true.insert(dst_local, l); }
                    }
                    if let (Some(k), Some(l)) = (const_order_bound(op1), operand_local(op2)) {
                        state.const_le.insert(dst_local, (l, k));
                    }
                }
                BinOp::Le => {
                    if let Some(lhs) = operand_local(op1) {
                        state.le_facts.insert(dst_local, lhs);
                        // Collection-specific: record (idx, coll) when rhs is a len() result.
                        if let Some(rhs) = operand_local(op2) {
                            let coll = state.len_of.get(&rhs).or_else(|| {
                                state.ref_base.get(&rhs).and_then(|b| state.len_of.get(b))
                            }).copied();
                            if let Some(coll) = coll {
                                state.le_for.insert(dst_local, (lhs, coll));
                            } else {
                                state.le_for.remove(&dst_local);
                            }
                        } else {
                            state.le_for.remove(&dst_local);
                        }
                    } else {
                        state.le_facts.remove(&dst_local);
                        state.le_for.remove(&dst_local);
                    }
                    state.lt_facts.remove(&dst_local);
                    state.ge_facts.remove(&dst_local);
                    state.gt_facts.remove(&dst_local);
                    // `!(cap(C) <= len(C))` ⟹ cap > len ⟹ spare on the FALSE edge.
                    record_spare(state, dst_local, op1, op2, false, true);
                    // `Le(local, const_k)` → const_le; `Le(const_k, local)` → const_ge.
                    if let (Some(l), Some(k)) = (operand_local(op1), const_order_bound(op2)) {
                        state.const_le.insert(dst_local, (l, k));
                    }
                    if let (Some(k), Some(l)) = (const_order_bound(op1), operand_local(op2)) {
                        state.const_ge.insert(dst_local, (l, k));
                        if k >= 1 { state.nonzero_if_true.insert(dst_local, l); }
                    }
                }
                BinOp::Gt => {
                    if let Some(lhs) = operand_local(op1) {
                        state.gt_facts.insert(dst_local, lhs);
                    } else {
                        state.gt_facts.remove(&dst_local);
                    }
                    state.lt_facts.remove(&dst_local);
                    state.ge_facts.remove(&dst_local);
                    state.le_facts.remove(&dst_local);
                    // `Gt(cap(C), len(C))` true ⟹ C has spare capacity.
                    record_spare(state, dst_local, op1, op2, true, true);
                    // `Gt(local, const_k)` → const_gt; `Gt(const_k, local)` → const_lt.
                    if let (Some(l), Some(k)) = (operand_local(op1), const_order_bound(op2)) {
                        state.const_gt.insert(dst_local, (l, k));
                        if k == 0 { state.nonzero_if_true.insert(dst_local, l); }
                    }
                    if let (Some(k), Some(l)) = (const_order_bound(op1), operand_local(op2)) {
                        state.const_lt.insert(dst_local, (l, k));
                    }
                }
                BinOp::Eq => {
                    state.lt_facts.remove(&dst_local);
                    state.ge_facts.remove(&dst_local);
                    state.le_facts.remove(&dst_local);
                    state.gt_facts.remove(&dst_local);
                    // `Eq(len(C), cap(C))` true ⟹ C is exactly full.
                    record_full(state, dst_local, op1, op2, true);
                    // `Eq(local, 0)` false ⟹ local ≠ 0 (early-return guard).
                    let l = operand_local(op1).zip(const_u64(op2).filter(|&k| k == 0))
                        .map(|(l, _)| l)
                        .or_else(|| {
                            const_u64(op1).filter(|&k| k == 0).and_then(|_| operand_local(op2))
                        });
                    if let Some(l) = l { state.nonzero_if_false.insert(dst_local, l); }
                    // `Eq(a, b)` false ⟹ a ≠ b (both plain locals).
                    if let (Some(a), Some(b)) = (operand_local(op1), operand_local(op2)) {
                        state.eq_pair_if_true.insert(dst_local, (a, b));
                    }
                }
                BinOp::Ne => {
                    state.lt_facts.remove(&dst_local);
                    state.ge_facts.remove(&dst_local);
                    state.le_facts.remove(&dst_local);
                    state.gt_facts.remove(&dst_local);
                    // `!(len(C) != cap(C))` ⟹ len == cap ⟹ full on the FALSE edge.
                    record_full(state, dst_local, op1, op2, false);
                    // `Ne(local, 0)` true ⟹ local ≠ 0.
                    let l = operand_local(op1).zip(const_u64(op2).filter(|&k| k == 0))
                        .map(|(l, _)| l)
                        .or_else(|| {
                            const_u64(op1).filter(|&k| k == 0).and_then(|_| operand_local(op2))
                        });
                    if let Some(l) = l { state.nonzero_if_true.insert(dst_local, l); }
                    // `Ne(a, b)` true ⟹ a ≠ b (both plain locals).
                    if let (Some(a), Some(b)) = (operand_local(op1), operand_local(op2)) {
                        state.ne_pair_if_true.insert(dst_local, (a, b));
                    }
                }
                // BitOr: if either operand is provably nonzero, the result is
                // nonzero — OR-ing in a nonzero value sets at least one bit.
                BinOp::BitOr => {
                    let lhs_nz = operand_local(op1)
                        .map_or(false, |l| state.nonzero.contains(&l))
                        || const_u64(op1).map_or(false, |v| v != 0);
                    let rhs_nz = operand_local(op2)
                        .map_or(false, |l| state.nonzero.contains(&l))
                        || const_u64(op2).map_or(false, |v| v != 0);
                    if lhs_nz || rhs_nz {
                        state.nonzero.insert(dst_local);
                    }
                    state.lt_facts.remove(&dst_local);
                    state.ge_facts.remove(&dst_local);
                    state.le_facts.remove(&dst_local);
                    state.gt_facts.remove(&dst_local);
                }
                // BitAnd: result ≤ min(lhs, rhs) for unsigned values.
                // A constant operand gives a direct upper bound — `x & 0x7F` ≤ 127.
                BinOp::BitAnd => {
                    let const_ub = const_u64(op2).or_else(|| const_u64(op1));
                    let src_ub_a = operand_local(op1).and_then(|l| state.const_upper.get(&l).copied());
                    let src_ub_b = operand_local(op2).and_then(|l| state.const_upper.get(&l).copied());
                    let best_ub = [const_ub, src_ub_a, src_ub_b]
                        .into_iter()
                        .flatten()
                        .min();
                    if let Some(ub) = best_ub {
                        let e = state.const_upper.entry(dst_local).or_insert(u64::MAX);
                        *e = (*e).min(ub);
                    }
                    state.lt_facts.remove(&dst_local);
                    state.ge_facts.remove(&dst_local);
                    state.le_facts.remove(&dst_local);
                    state.gt_facts.remove(&dst_local);
                }
                // Rem: `a % b` is in [0, b-1] when b is a nonzero constant.
                BinOp::Rem => {
                    if let Some(divisor) = const_u64(op2).filter(|&d| d > 0) {
                        let ub = divisor.saturating_sub(1);
                        let e = state.const_upper.entry(dst_local).or_insert(u64::MAX);
                        *e = (*e).min(ub);
                    }
                    state.lt_facts.remove(&dst_local);
                    state.ge_facts.remove(&dst_local);
                    state.le_facts.remove(&dst_local);
                    state.gt_facts.remove(&dst_local);
                }
                // Shr: right-shifting a value with a known upper bound reduces it.
                // `a >> n` ≤ `const_upper[a] >> n`.
                BinOp::Shr => {
                    let ty = op1.ty(body, tcx);
                    // Shifting a negative value keeps it negative, so no
                    // bound follows for signed operands.
                    if let Some(shift) = const_u64(op2)
                        && let TyKind::Uint(uint) = ty.kind()
                    {
                        let bits = uint
                            .bit_width()
                            .unwrap_or_else(|| tcx.data_layout.pointer_size().bits());
                        let type_max = u128::MAX >> (128 - bits);
                        let src_ub = operand_local(op1)
                            .and_then(|l| state.const_upper.get(&l).copied())
                            .map_or(type_max, u128::from);
                        // A `u128` shifted by less than 64 may still not fit.
                        let shifted = u32::try_from(shift).ok().and_then(|s| src_ub.checked_shr(s));
                        if let Some(Ok(shifted_ub)) = shifted.map(u64::try_from) {
                            let e = state.const_upper.entry(dst_local).or_insert(u64::MAX);
                            *e = (*e).min(shifted_ub);
                        }
                    }
                    state.lt_facts.remove(&dst_local);
                    state.ge_facts.remove(&dst_local);
                    state.le_facts.remove(&dst_local);
                    state.gt_facts.remove(&dst_local);
                }
                // Mul: derive const_upper for the product and flag mul_overflow when
                // the product might exceed isize::MAX (the max valid allocation size).
                // This catches `n * size_of::<T>()` patterns in unchecked allocators.
                BinOp::Mul => {
                    // An upper bound on a signed operand says nothing about its
                    // magnitude (`-1 * -55296`), so only unsigned operands count.
                    let unsigned = !op1.ty(body, tcx).is_signed();
                    let ua = const_u64(op1)
                        .or_else(|| operand_local(op1).and_then(|l| state.const_upper.get(&l).copied()))
                        .filter(|_| unsigned);
                    let ub = const_u64(op2)
                        .or_else(|| operand_local(op2).and_then(|l| state.const_upper.get(&l).copied()))
                        .filter(|_| unsigned);
                    match (ua, ub) {
                        (Some(a), Some(b)) => {
                            let product = (a as u128).saturating_mul(b as u128);
                            record_upper(state, dst_local, product);
                            // Flag overflow only when product can exceed isize::MAX.
                            if exceeds_target_isize_max(tcx, product) {
                                state.mul_overflow.insert(dst_local);
                            } else {
                                state.mul_overflow.remove(&dst_local);
                            }
                        }
                        _ => {
                            // At least one operand unbounded → may overflow.
                            state.mul_overflow.insert(dst_local);
                        }
                    }
                    state.lt_facts.remove(&dst_local);
                    state.ge_facts.remove(&dst_local);
                    state.le_facts.remove(&dst_local);
                    state.gt_facts.remove(&dst_local);
                }
                // Add: flag mul_overflow when the integer sum might exceed isize::MAX.
                // Targets `len + extra` patterns before unchecked allocation.
                // Only fires for integer dst types; pointer offset uses BinOp::Offset.
                BinOp::Add => {
                    let dst_ty = body.local_decls[dst_local].ty;
                    if matches!(dst_ty.kind(), TyKind::Int(..) | TyKind::Uint(..)) {
                        let ua = const_u64(op1)
                            .or_else(|| operand_local(op1).and_then(|l| state.const_upper.get(&l).copied()));
                        let ub = const_u64(op2)
                            .or_else(|| operand_local(op2).and_then(|l| state.const_upper.get(&l).copied()));
                        match (ua, ub) {
                            (Some(a), Some(b)) => {
                                let sum = (a as u128) + (b as u128);
                                record_upper(state, dst_local, sum);
                                if exceeds_target_isize_max(tcx, sum) {
                                    state.mul_overflow.insert(dst_local);
                                } else {
                                    state.mul_overflow.remove(&dst_local);
                                }
                            }
                            _ => {
                                state.mul_overflow.insert(dst_local);
                            }
                        }
                    }
                    state.lt_facts.remove(&dst_local);
                    state.ge_facts.remove(&dst_local);
                    state.le_facts.remove(&dst_local);
                    state.gt_facts.remove(&dst_local);
                }
                // MulWithOverflow / AddWithOverflow: debug-mode checked variants.
                // Produce a (value, overflow_bool) tuple whose field 0 is extracted
                // in the next statement. Mirror the Mul/Add handling so that
                // mul_overflow is set on the tuple; the field read arm propagates it.
                BinOp::MulWithOverflow => {
                    // As for `Mul`: signed operand bounds bound nothing.
                    let unsigned = !op1.ty(body, tcx).is_signed();
                    let ua = const_u64(op1)
                        .or_else(|| operand_local(op1).and_then(|l| state.const_upper.get(&l).copied()))
                        .filter(|_| unsigned);
                    let ub = const_u64(op2)
                        .or_else(|| operand_local(op2).and_then(|l| state.const_upper.get(&l).copied()))
                        .filter(|_| unsigned);
                    match (ua, ub) {
                        (Some(a), Some(b)) => {
                            let product = (a as u128).saturating_mul(b as u128);
                            record_upper(state, dst_local, product);
                            if exceeds_target_isize_max(tcx, product) {
                                state.mul_overflow.insert(dst_local);
                            } else {
                                state.mul_overflow.remove(&dst_local);
                            }
                        }
                        _ => { state.mul_overflow.insert(dst_local); }
                    }
                }
                BinOp::AddWithOverflow => {
                    let dst_ty = body.local_decls[dst_local].ty;
                    let elem_ty = match dst_ty.kind() {
                        rustc_middle::ty::TyKind::Tuple(fields) => fields.first().copied().unwrap_or(dst_ty),
                        _ => dst_ty,
                    };
                    if matches!(elem_ty.kind(), TyKind::Int(..) | TyKind::Uint(..)) {
                        let ua = const_u64(op1)
                            .or_else(|| operand_local(op1).and_then(|l| state.const_upper.get(&l).copied()));
                        let ub = const_u64(op2)
                            .or_else(|| operand_local(op2).and_then(|l| state.const_upper.get(&l).copied()));
                        match (ua, ub) {
                            (Some(a), Some(b)) => {
                                let sum = (a as u128) + (b as u128);
                                record_upper(state, dst_local, sum);
                                if exceeds_target_isize_max(tcx, sum) {
                                    state.mul_overflow.insert(dst_local);
                                } else {
                                    state.mul_overflow.remove(&dst_local);
                                }
                            }
                            _ => { state.mul_overflow.insert(dst_local); }
                        }
                    }
                }
                _ => {
                    state.lt_facts.remove(&dst_local);
                    state.ge_facts.remove(&dst_local);
                    state.le_facts.remove(&dst_local);
                    state.gt_facts.remove(&dst_local);
                }
            }
        }
        // Constant assignment: `_x = const N`.
        // Extract the scalar value and record it directly as domain facts so that
        // callers of e.g. `new_unchecked(5)` are suppressed without needing a guard.
        Rvalue::Use(Operand::Constant(c), _) => {
            let val_opt: Option<u64> = c.const_
                .try_to_scalar_int()
                .and_then(|si| si.to_bits(si.size()).try_into().ok());
            if let Some(val) = val_opt {
                if val != 0 {
                    state.nonzero.insert(dst_local);
                } else {
                    state.nonzero.remove(&dst_local);
                }
                state.const_upper.insert(dst_local, val);
                state.const_lower.insert(dst_local, val);
            }
            state.points_to.remove(&dst_local);
            state.local_proto.remove(&dst_local);
            state.init.remove(&dst_local);
            state.buf_written.remove(&dst_local);
            state.lt_facts.remove(&dst_local);
            state.ge_facts.remove(&dst_local);
            state.le_facts.remove(&dst_local);
            state.gt_facts.remove(&dst_local);
            state.bounded.remove(&dst_local);
            state.bounded_or_eq.remove(&dst_local);
        }
        _ => {
            // Unknown rvalue: clear tracking on dst.
            state.points_to.remove(&dst_local);
            state.local_proto.remove(&dst_local);
            state.init.remove(&dst_local);
            state.buf_written.remove(&dst_local);
            state.lt_facts.remove(&dst_local);
            state.ge_facts.remove(&dst_local);
            state.le_facts.remove(&dst_local);
            state.gt_facts.remove(&dst_local);
            state.bounded.remove(&dst_local);
            state.bounded_or_eq.remove(&dst_local);
            // For a projected move, also clear the base local to prevent stale tracking.
            // E.g. `_dst = move _src.field` leaves `_src` tracked but field is gone.
            if let Rvalue::Use(Operand::Move(src), _) = rvalue {
                if !src.projection.is_empty() {
                    // Moving out of a field consumes it — clear field_owned entry.
                    if let Some(field_idx) = last_simple_field_idx(src.projection.as_ref()) {
                        state.field_owned.remove(&(src.local, field_idx));
                    }
                    state.points_to.remove(&src.local);
                    state.local_proto.remove(&src.local);
                    state.init.remove(&src.local);
                    state.buf_written.remove(&src.local);
                    state.lt_facts.remove(&src.local);
                    state.ge_facts.remove(&src.local);
                    state.le_facts.remove(&src.local);
                    state.gt_facts.remove(&src.local);
                    state.bounded.remove(&src.local);
                    state.bounded_or_eq.remove(&src.local);
                }
            }
        }
    }

    // Type-level invariants: after any assignment, enforce facts that hold
    // unconditionally for the destination local's declared type.
    // E.g. a local of type NonZeroU32 is always nonzero; a u8 is always ≤ 255.
    // This catches parameters, return values, and intermediate copies.
    if dst.projection.is_empty() {
        let dst_ty = body.local_decls[dst_local].ty;
        enforce_type_facts(state, tcx, dst_local, dst_ty);
    }
}

pub fn apply_terminator<'tcx>(
    state: &mut BlockState,
    tcx: TyCtxt<'tcx>,
    body: &Body<'tcx>,
    bb: BasicBlock,
    term: &Terminator<'tcx>,
    summaries: &SummaryMap,
) {
    forget_untracked_descriptions(state);
    transfer_terminator(state, tcx, body, bb, term, summaries);
    if let TerminatorKind::Call { destination, .. } = &term.kind
        && state.untracked.contains(&destination.local)
    {
        keep_type_facts_only(state, tcx, body, destination.local);
    }
}

/// A comparison of an untracked local holds only for the moment it was made,
/// so nothing may be concluded from it at a later branch or assertion.
fn forget_untracked_descriptions(state: &mut BlockState) {
    if state.untracked.is_empty() {
        return;
    }
    let untracked = std::mem::take(&mut state.untracked);
    state.forget_derived_from_any(|local| untracked.contains(&local));
    state.untracked = untracked;
}

fn transfer_terminator<'tcx>(
    state: &mut BlockState,
    tcx: TyCtxt<'tcx>,
    body: &Body<'tcx>,
    bb: BasicBlock,
    term: &Terminator<'tcx>,
    summaries: &SummaryMap,
) {
    state.collection_bounds.terminator(tcx, body, &term.kind);
    match &term.kind {
        TerminatorKind::Call { func, args, destination, .. } => {
            if destination.projection.is_empty() {
                state.forget_signed_value(destination.local);
                state.stale_results.remove(&destination.local);
                state.forget_derived_from(destination.local);
            } else if !destination.is_indirect() {
                keep_type_facts_only(state, tcx, body, destination.local);
            }
            // Resolve the callee: a direct fn item, or an indirect call through a
            // fn pointer whose reified target we tracked (vtable/fn-ptr resolution).
            // For trait method calls (e.g. `<SharedPtr as Clone>::clone`), MIR stores the
            // TRAIT method's def_id with substitutions.  Our summary map keys on the
            // concrete IMPL's def_id, so we resolve the instance first.
            let callee = func.const_fn_def()
                .map(|(id, substs)| {
                    use rustc_middle::ty::{Instance, InstanceKind};
                    // Trait method calls use the TRAIT's def_id in MIR; our summary map
                    // keys on the concrete IMPL's def_id.  Only attempt resolution for
                    // AssocFn items (trait methods) to avoid ICEs on generic contexts.
                    // Use the caller's param_env so type normalization doesn't fail on
                    // abstract type parameters.
                    // Only resolve if this is a trait method (trait_of_assoc returns Some).
                    let is_trait_method = tcx.trait_of_assoc(id).is_some();
                    if is_trait_method {
                        let typing_env = TypingEnv::post_analysis_no_rigid_aliases(tcx, body.source.def_id());
                        Instance::try_resolve(tcx, typing_env, id, substs)
                            .ok()
                            .flatten()
                            .and_then(|inst| match inst.def {
                                InstanceKind::Item(did) => Some(did),
                                _ => None,
                            })
                            .unwrap_or(id)
                    } else {
                        id
                    }
                })
                .or_else(|| {
                    operand_local(func).and_then(|l| state.fn_ptr_targets.get(&l).copied())
                });
            let path = callee.map(|id| items::item(tcx, id));
            // Reallocation invalidates outstanding pointers into the buffer:
            // `let p = self.v.as_mut_ptr(); self.v.push(x); use(p)`. When a
            // reallocating method is called on an owner, every pointer currently
            // aliasing that owner is marked stale (MaybeFreed — realloc is
            // capacity-conditional), so a later use is flagged as a potential
            // use-after-free. Done BEFORE invalidate_owner_args, which would
            // otherwise drop the aliases on the `&mut` receiver.
            // Which argument's buffer (if any) does this call reallocate? Either a
            // direct Vec/String realloc method (the receiver), or a callee
            // summarised as `reallocs_param` (a wrapper like
            // BitVec::into_boxed_slice → Vec::into_boxed_slice).
            let realloc_recv: Option<Local> =
                if callee.is_some_and(|id| is_reallocating_method(&items::item(tcx, id))) {
                    args.first().and_then(|a| operand_local(&a.node))
                } else if let Some(n) =
                    callee.and_then(|id| summaries.get(&id)).and_then(|s| s.reallocs_param)
                {
                    crate::analysis::summary::nth_arg_local(args, n)
                } else {
                    None
                };
            if let Some(recv) = realloc_recv {
                // The buffer owner is what the receiver aliases (a `&mut v`
                // reborrow), or the receiver itself when it is the owner value
                // (a by-value `self` passed to a wrapper).
                let owners: Vec<Local> = {
                    let aliased: Vec<Local> = state.owners_of(recv).collect();
                    if aliased.is_empty() { vec![recv] } else { aliased }
                };
                // Record any *parameter* owner so this body itself gets a
                // `reallocs_param` summary (propagating the effect up wrappers).
                for &o in &owners {
                    if is_param(body, o) {
                        state.realloced_params.insert(o);
                    }
                }
                // Mark stale every handle aliasing the reallocated buffer, except
                // reference (`&mut Vec`) handles — the collection itself stays
                // valid; only pointers/handles into its buffer go stale. (Marking
                // a `&mut` handle would let an opaque call's arg-escape corrupt
                // the shared object.)
                let stale: Vec<Local> = state
                    .owner_alias
                    .iter()
                    .filter(|(p, set)| {
                        owners.iter().any(|o| set.contains(o))
                            && !matches!(body.local_decls[**p].ty.kind(), TyKind::Ref(..))
                    })
                    .map(|(p, _)| *p)
                    .collect();
                for p in stale {
                    // Distinct object per stale pointer (namespaced away from
                    // call-site and summary object ids) so they don't share state.
                    let obj = ObjectId(REALLOC_BASE + p.as_u32());
                    state.heap.insert(obj, HeapState::MaybeFreed);
                    state.points_to.insert(p, std::iter::once(obj).collect());
                    state.owner_alias.remove(&p);
                }
            }

            // An accessor that *returns* a pointer into a parameter does not
            // reassign that parameter, so passing it by `&mut` must not break the
            // alias — skip invalidation for that argument.
            let alias_src_arg = callee
                .and_then(|id| summaries.get(&id))
                .and_then(|s| s.returns_alias_of_param);

            // A call may reach (and reassign a field of) any owner passed to it
            // by MUTABLE reference — conservatively break those aliases so a
            // later free isn't flagged on the strength of a now-stale alias.
            // Shared (`&`) borrows can't reassign the field, so they preserve it.
            invalidate_owner_args(state, body, args, alias_src_arg);
            // The destination is being redefined by the call.
            state.invalidate_owner(destination.local);
            state.owner_alias.remove(&destination.local);

            // Mutable arguments and shared references with interior
            // mutability may change facts about their referents. By-value
            // aggregates can carry those references too. Their root sets
            // merge fields and do not distinguish mutable from shared roots.
            let typing_env = TypingEnv::post_analysis_no_rigid_aliases(tcx, body.source.def_id());
            for (index, arg) in args.iter().enumerate() {
                let (Operand::Copy(place) | Operand::Move(place)) = &arg.node else { continue };
                let ty = place.ty(body, tcx).ty;
                let may_write = match ty.kind() {
                    TyKind::Ref(_, ty, mutability) => mutability.is_mut()
                        || !ty.is_freeze(tcx, typing_env),
                    TyKind::RawPtr(_, mutability) => mutability.is_mut(),
                    TyKind::Adt(..)
                    | TyKind::Array(..)
                    | TyKind::Tuple(..)
                    | TyKind::Closure(..)
                    | TyKind::Coroutine(..)
                    | TyKind::CoroutineClosure(..) => state.collection_write_targets.contains_key(&place.local),
                    _ => false,
                };
                if may_write {
                    state.forget_collection_facts_through(place.local);
                    let shared_ref = matches!(ty.kind(), TyKind::Ref(_, _, m) if !m.is_mut());
                    let address_only = index == 0 && path.as_ref().is_some_and(is_maybe_uninit_as_mut_ptr);
                    let read_only_aggregate = place.projection.is_empty()
                        && is_read_only_call_argument(
                            tcx, typing_env, ty, &mut HashSet::new(), &mut HashSet::new(),
                        );
                    if !(shared_ref || address_only || read_only_aggregate) {
                        state.forget_initialization_through(place.local);
                    }
                }
            }

            if destination.projection.is_empty() {
                state.ref_base.remove(&destination.local);
                state.collection_write_targets.remove(&destination.local);
                state.forget_collection_facts(destination.local);
            } else {
                state.forget_collection_facts_through(destination.local);
                if destination.is_indirect() {
                    state.forget_initialization_through(destination.local);
                }
            }

            let (Some(def_id), Some(path)) = (callee, path) else {
                escape_raw_ptr_args(state, body, args);
                return;
            };

            // Only track if destination is a plain local (no projection).
            if !destination.projection.is_empty() {
                escape_raw_ptr_args(state, body, args);
                return;
            }
            let dest = destination.local;

            // value-range clears for dest
            state.nonzero.remove(&dest);
            state.nonzero_if_true.remove(&dest);
            state.nonzero_if_false.remove(&dest);
            state.finite.remove(&dest);
            state.finite_if_true.remove(&dest);
            state.nan_if_true.remove(&dest);
            state.const_upper.remove(&dest);
            state.const_lower.remove(&dest);
            state.const_lt.remove(&dest);
            state.const_le.remove(&dest);
            state.const_gt.remove(&dest);
            state.const_ge.remove(&dest);
            state.fd_origin.remove(&dest);
            state.fd_consumed.remove(&dest);
            state.array_components.remove(&dest);
            state.ne_pair_if_true.remove(&dest);
            state.eq_pair_if_true.remove(&dest);
            state.keys_are_ne.retain(|&(a, b)| a != dest && b != dest);
            state.eq_locals.retain(|&(a, b)| a != dest && b != dest);
            state.cast_origin.remove(&dest);
            // Record `len()`/`capacity()` results so a following comparison can be
            // attributed to the receiver collection.
            // `coll.is_empty()` on a std sequence: non-empty on the false edge.
            // Matched by resolved item, so a user `is_empty` (which may mean
            // anything) never feeds the fact.
            if path.is_method_of_any(STD_SEQUENCES, "is_empty")
                && let Some(recv) = first_arg_local(args)
            {
                state.nonempty_if_false.insert(dest, state.deref_base(recv));
            }
            // By convention, not by item: any collection's `len`/`capacity`
            // method (std, heapless, arrayvec, smallvec, user types alike).
            if path.name_in(&["len", "capacity"]) {
                if let Some(recv) = first_arg_local(args) {
                    let coll = state.deref_base(recv);
                    if path.name_is("capacity") {
                        state.cap_of.insert(dest, coll);
                    } else {
                        state.len_of.insert(dest, coll);
                    }
                }
            }
            // Record is_nan() / is_finite() results for the `finite` domain.
            // is_nan(recv) → true if NaN; false → finite (not NaN).
            // is_finite(recv) → true if finite; false → NaN or infinite.
            if path.is_method_of_any(items::FLOAT_OWNERS, "is_nan") {
                if let Some(recv) = first_arg_local(args) {
                    state.nan_if_true.insert(dest, recv);
                }
            } else if path.is_method_of_any(items::FLOAT_OWNERS, "is_finite") {
                if let Some(recv) = first_arg_local(args) {
                    state.finite_if_true.insert(dest, recv);
                }
            }

            // Deref/DerefMut yield a view of the receiver collection; carry
            // `ref_base` through so a subsequent `PtrMetadata`/`Len` on the
            // result attributes to the collection (heapless::Vec etc.).
            if path.is_any_or_impl(&["std::ops::Deref::deref", "std::ops::DerefMut::deref_mut"]) {
                if let Some(recv) = first_arg_local(args) {
                    state.ref_base.insert(dest, state.deref_base(recv));
                }
            }

            // fd-lifecycle: track into_raw_fd → from_raw_fd ownership transfer.
            if is_into_raw_fd(&path) {
                state.fd_origin.insert(dest);
            } else if is_from_raw_fd_call(&path) {
                if let Some(arg) = first_arg_local(args) {
                    state.fd_consumed.insert(arg);
                }
            }

            // Thread spawn: from this point on, concurrent env access is unsafe.
            if path.is_any(&[
                "std::thread::spawn",
                "std::thread::Builder::spawn",
                "std::thread::Builder::spawn_unchecked",
            ]) {
                state.thread_spawned = true;
            }

            // PartialEq::ne / PartialEq::eq called on struct types (e.g. slotmap keys)
            // compile to method calls, not BinOp::Ne/Eq.  Record the same pair map so
            // that a `if k1 != k2 { get_disjoint_unchecked_mut([k1, k2]) }` guard on
            // struct-typed keys reaches the same SwitchInt edge suppression as integers.
            // args[0] = &self, args[1] = &other — look through ref_base to get the
            // referent locals.
            if path.is_any_or_impl(&["std::cmp::PartialEq::ne", "std::cmp::PartialEq::eq"]) && args.len() == 2 {
                let arg_deref = |idx: usize| -> Option<Local> {
                    args.get(idx).and_then(|a| operand_local(&a.node)).map(|l| state.deref_base(l))
                };
                if let (Some(a), Some(b)) = (arg_deref(0), arg_deref(1)) {
                    if path.name_is("ne") {
                        state.ne_pair_if_true.insert(dest, (a, b));
                    } else {
                        state.eq_pair_if_true.insert(dest, (a, b));
                    }
                }
            }

            if is_raw_realloc(&path) {
                // realloc(old_ptr, layout, new_size): the old pointer is consumed (like dealloc)
                // and the return value is a fresh raw-owned allocation (like alloc).
                // Keep points_to[old_ptr] so subsequent dealloc(old_ptr) is detected as a double-free.
                let obj_id = ObjectId(bb.index() as u32);
                if let Some(src) = first_arg_local(args) {
                    let objs: Vec<_> = state.objects_for(src).collect();
                    for id in objs {
                        if matches!(state.heap.get(&id), Some(HeapState::RawOwned)) {
                            state.heap.insert(id, HeapState::Reconstituted);
                        }
                    }
                    // Do NOT remove points_to[src] — keep it so freed_kind(old_ptr) can
                    // detect subsequent uses as double-free or UAF.
                }
                // Return value is a new RawOwned allocation (may be null, but tracking it
                // enables double-free detection if it's passed to dealloc twice).
                state.points_to.insert(dest, std::iter::once(obj_id).collect());
                state.heap.insert(obj_id, HeapState::RawOwned);
                state.init.remove(&dest);
                state.buf_written.remove(&dest);
                state.lt_facts.remove(&dest);
                state.ge_facts.remove(&dest);
                state.le_facts.remove(&dest);
                state.gt_facts.remove(&dest);
                state.bounded.remove(&dest);
                state.bounded_or_eq.remove(&dest);
            } else if is_into_raw(&path) {
                // Allocation-site abstraction: all allocations at this call site share ObjectId.
                let obj_id = ObjectId(bb.index() as u32);
                state.points_to.insert(dest, std::iter::once(obj_id).collect());
                // Strong update: mark as freshly owned regardless of prior state.
                state.heap.insert(obj_id, HeapState::RawOwned);
                state.init.remove(&dest);
                state.buf_written.remove(&dest);
                state.lt_facts.remove(&dest);
                state.ge_facts.remove(&dest);
                state.le_facts.remove(&dest);
                state.gt_facts.remove(&dest);
                state.bounded.remove(&dest);
                state.bounded_or_eq.remove(&dest);
            } else if is_from_raw(&path) {
                let mut reconstructed_from: Option<Local> = None;
                // Accept projected places (e.g. `from_raw(w.ptr)`) by falling back to the
                // base local; same policy as mem::forget.  Using the base is sound: we
                // reconstitute all objects tracked on it, which is conservative (may miss
                // leaks of sibling fields) but never produces spurious leak/double-free.
                let src_local =
                    first_arg_local(args).or_else(|| first_arg_base_local(args));
                if let Some(src) = src_local {
                    let objs: Vec<_> = state.objects_for(src).collect();
                    for id in objs {
                        // Transition RawOwned → Reconstituted so the checker can detect
                        // a second from_raw on the same object.
                        if matches!(state.heap.get(&id), Some(HeapState::RawOwned)) {
                            state.heap.insert(id, HeapState::Reconstituted);
                        }
                    }
                    reconstructed_from = Some(src);
                }
                state.points_to.remove(&dest);
                state.local_proto.remove(&dest);
                // The reconstructed container (e.g. the `Vec` from
                // `Vec::from_raw_parts(ptr, ..)`) owns the same buffer the input
                // pointer pointed into, so it aliases whatever that pointer did.
                // This lets `BitVec::into_vec` be summarised as returning a value
                // aliasing `self`'s buffer.
                state.owner_alias.remove(&dest);
                if let Some(src) = reconstructed_from {
                    if let Some(owners) = state.owner_alias.get(&src).cloned() {
                        state.owner_alias.insert(dest, owners);
                    }
                }
                state.init.remove(&dest);
                state.buf_written.remove(&dest);
                state.lt_facts.remove(&dest);
                state.ge_facts.remove(&dest);
                state.le_facts.remove(&dest);
                state.gt_facts.remove(&dest);
                state.bounded.remove(&dest);
                state.bounded_or_eq.remove(&dest);
            } else if is_mem_forget(&path) {
                // Use base-local extraction so `mem::forget(container.field)` is handled.
                if let Some(src) = first_arg_base_local(args) {
                    let objs: Vec<_> = state.objects_for(src).collect();
                    for id in objs {
                        state.heap.insert(id, HeapState::Escaped);
                    }
                    state.points_to.remove(&src);
                    let proto_ids = state.local_proto.remove(&src).unwrap_or_default();
                    for proto_id in &proto_ids {
                        state.typestate.insert(*proto_id, ProtocolState::Forgotten);
                    }
                    // If no ProtocolId was tracked (e.g., guard received as a parameter),
                    // check whether the local's type looks like a guard. If so, flag that
                    // an untracked forget occurred so the lock-state checker isn't confused.
                    if proto_ids.is_empty() {
                        let ty = body.local_decls[src].ty;
                        if is_guard_type(tcx, ty) {
                            state.untracked_forget_seen = true;
                        }
                    }
                    state.init.remove(&src);
                    state.buf_written.remove(&src);
                }
                state.points_to.remove(&dest);
                state.local_proto.remove(&dest);
                state.init.remove(&dest);
                state.buf_written.remove(&dest);
                state.lt_facts.remove(&dest);
                state.ge_facts.remove(&dest);
                state.le_facts.remove(&dest);
                state.gt_facts.remove(&dest);
                state.bounded.remove(&dest);
                state.bounded_or_eq.remove(&dest);
            } else if is_epoch_pin(&path) {
                let proto_id = ProtocolId(bb.index() as u32);
                state.local_proto.entry(dest).or_default().insert(proto_id);
                state.typestate.insert(proto_id, ProtocolState::Active);
                state.init.remove(&dest);
                state.buf_written.remove(&dest);
                state.lt_facts.remove(&dest);
                state.ge_facts.remove(&dest);
                state.le_facts.remove(&dest);
                state.gt_facts.remove(&dest);
                state.bounded.remove(&dest);
                state.bounded_or_eq.remove(&dest);
            } else if is_lock_acquire(&path) {
                let proto_id = ProtocolId(bb.index() as u32);
                state.local_proto.entry(dest).or_default().insert(proto_id);
                state.typestate.insert(proto_id, ProtocolState::Active);
                state.init.remove(&dest);
                state.buf_written.remove(&dest);
                state.lt_facts.remove(&dest);
                state.ge_facts.remove(&dest);
                state.le_facts.remove(&dest);
                state.gt_facts.remove(&dest);
                state.bounded.remove(&dest);
                state.bounded_or_eq.remove(&dest);
            } else if is_maybe_uninit_assume_init(&path) {
                // assume_init / assume_init_read: extract the inner value from MaybeUninit.
                // Clear init tracking on the source (the MaybeUninit is consumed / read).
                // Propagate points_to from src to dest so ownership tracks through: two
                // assume_init calls on the same MaybeUninit<*mut T> yield two locals
                // pointing to the same allocation, enabling double-free detection.
                if let Some(src) = first_arg_local(args) {
                    state.init.remove(&src);
                    if let Some(objs) = state.points_to.get(&src).cloned() {
                        if !objs.is_empty() {
                            state.points_to.insert(dest, objs);
                        } else {
                            state.points_to.remove(&dest);
                        }
                    } else {
                        state.points_to.remove(&dest);
                    }
                } else {
                    state.points_to.remove(&dest);
                }
                state.local_proto.remove(&dest);
                state.init.remove(&dest);
                state.buf_written.remove(&dest);
                state.lt_facts.remove(&dest);
                state.ge_facts.remove(&dest);
                state.le_facts.remove(&dest);
                state.gt_facts.remove(&dest);
                state.bounded.remove(&dest);
                state.bounded_or_eq.remove(&dest);
            } else if is_maybe_uninit_init(&path) {
                // MaybeUninit::new(val) / zeroed(): dest IS the new MaybeUninit<T>.
                // Propagate points_to from the wrapped value so ownership tracks through.
                if let Some(src) = first_arg_local(args) {
                    if let Some(objs) = state.points_to.get(&src).cloned() {
                        if !objs.is_empty() {
                            state.points_to.insert(dest, objs);
                        } else {
                            state.points_to.remove(&dest);
                        }
                    } else {
                        state.points_to.remove(&dest);
                    }
                } else {
                    state.points_to.remove(&dest);
                }
                state.init.insert(dest, InitState::Initialized);
                state.buf_written.remove(&dest);
                state.local_proto.remove(&dest);
                state.lt_facts.remove(&dest);
                state.ge_facts.remove(&dest);
                state.le_facts.remove(&dest);
                state.gt_facts.remove(&dest);
                state.bounded.remove(&dest);
                state.bounded_or_eq.remove(&dest);
            } else if is_maybe_uninit_write(&path) {
                // MaybeUninit::write(&mut self, val) -> &mut T: mutates self in place.
                // The RETURN (dest) is &mut T, not MaybeUninit — set init on the
                // underlying MaybeUninit local via ref_base[self_ref] → mu_local.
                if let Some(self_ref) = first_arg_local(args) {
                    let mu_local = state.ref_base.get(&self_ref).copied().unwrap_or(self_ref);
                    state.init.insert(mu_local, InitState::Initialized);
                }
                state.init.remove(&dest);
                state.buf_written.remove(&dest);
                state.local_proto.remove(&dest);
                state.lt_facts.remove(&dest);
                state.ge_facts.remove(&dest);
                state.le_facts.remove(&dest);
                state.gt_facts.remove(&dest);
                state.bounded.remove(&dest);
                state.bounded_or_eq.remove(&dest);
            } else if is_maybe_uninit_as_mut_ptr(&path) {
                // MaybeUninit::as_mut_ptr(&mut self) -> *mut T: record the mapping
                // ptr → mu_local so projected writes (*ptr).field_i = val can be
                // attributed back to the MaybeUninit for field-completeness tracking.
                if let Some(self_ref) = first_arg_local(args) {
                    let mu_local = state.ref_base.get(&self_ref).copied().unwrap_or(self_ref);
                    state.mu_raw_ptr.insert(dest, mu_local);
                }
                state.init.remove(&dest);
                state.buf_written.remove(&dest);
                state.local_proto.remove(&dest);
                state.lt_facts.remove(&dest);
                state.ge_facts.remove(&dest);
                state.le_facts.remove(&dest);
                state.gt_facts.remove(&dest);
                state.bounded.remove(&dest);
                state.bounded_or_eq.remove(&dest);
            } else if is_buf_write(&path) {
                // BufMut::put_slice / put_bytes / put — the self/buf argument has bytes written.
                // Record that the first argument (the buf local) had bytes written to it.
                if let Some(buf_local) = first_arg_local(args) {
                    state.buf_written.insert(buf_local);
                }
                // The return dest (usually unit) gets cleared of any stale tracking.
                state.init.remove(&dest);
                state.buf_written.remove(&dest);
                state.points_to.remove(&dest);
                state.local_proto.remove(&dest);
                state.lt_facts.remove(&dest);
                state.ge_facts.remove(&dest);
                state.le_facts.remove(&dest);
                state.gt_facts.remove(&dest);
                state.bounded.remove(&dest);
                state.bounded_or_eq.remove(&dest);
            } else if is_ptr_read(&path) {
                if let Some(src) = first_arg_local(args) {
                    if let Some(objs) = state.points_to.get(&src).cloned() {
                        if !objs.is_empty() {
                            state.points_to.insert(dest, objs);
                        } else {
                            state.points_to.remove(&dest);
                        }
                    } else {
                        state.points_to.remove(&dest);
                    }
                } else {
                    state.points_to.remove(&dest);
                }
                state.local_proto.remove(&dest);
                state.init.remove(&dest);
                state.buf_written.remove(&dest);
                state.lt_facts.remove(&dest);
                state.ge_facts.remove(&dest);
                state.le_facts.remove(&dest);
                state.gt_facts.remove(&dest);
                state.bounded.remove(&dest);
                state.bounded_or_eq.remove(&dest);
            } else if let Some(summary) = summaries.get(&def_id) {
                // Known local function: apply its pre-computed interprocedural summary.
                apply_fn_summary(state, body, args, dest, bb, summary);
                // For provenance-preserving wrapper functions (NonNull::as_ptr, ptr::cast, etc.)
                // that have a computed summary, the summary may not set returns_ptr_of_param
                // (e.g. because self: NonNull<T> is not seeded as a raw-ptr param).
                // Apply the is_owned_buffer_accessor heuristic as a fallback to recover
                // points_to tracking that the summary cleared.
                if crate::is_owned_buffer_accessor(&path) && !state.points_to.contains_key(&dest) {
                    if let Some(arg0) = first_arg_local(args) {
                        let arg0_pts = state.points_to.get(&arg0).cloned();
                        if std::env::var_os("SAN_DBG2").is_some() && path.name_is("as_ptr") {
                            eprintln!("FALLBACK as_ptr in {:?} arg0={:?} pts={:?}",
                                tcx.def_path_str(body.source.def_id()), arg0, arg0_pts);
                        }
                        if let Some(objs) = arg0_pts {
                            if !objs.is_empty() {
                                state.points_to.insert(dest, objs);
                            }
                        }
                    }
                }
                state.init.remove(&dest);
                state.buf_written.remove(&dest);
                state.lt_facts.remove(&dest);
                state.ge_facts.remove(&dest);
                state.le_facts.remove(&dest);
                state.gt_facts.remove(&dest);
                state.bounded.remove(&dest);
                state.bounded_or_eq.remove(&dest);
            } else {
                // Unrecognized call: for known pointer-arithmetic / provenance-preserving
                // functions (ptr::add, ptr::sub, ptr::offset, NonNull transforms), propagate
                // the owner_alias from arg 0 to dest instead of escaping. These functions
                // have `is_owned_buffer_accessor = true` but their MIR may not be available
                // to compute a proper summary, causing the normal path to fail.
                if crate::is_owned_buffer_accessor(&path) {
                    if let Some(arg0) = first_arg_local(args) {
                        // Propagate owner_alias (for stale-detection) and points_to (for freed state).
                        if let Some(owners) = state.owner_alias.get(&arg0).cloned() {
                            if !owners.is_empty() {
                                state.owner_alias.insert(dest, owners);
                            }
                        }
                        if let Some(objs) = state.points_to.get(&arg0).cloned() {
                            if !objs.is_empty() {
                                state.points_to.insert(dest, objs);
                            }
                        }
                    }
                    // Don't escape the source arg — it's being read, not consumed.
                } else if is_ptr_write_to_first_arg(&path) {
                    // ptr::write / write_bytes / copy_from write data through their
                    // first (self/dst) argument but do NOT consume the pointer itself.
                    // Keep tracking alive and set buf_written for any BufMut owner.
                    if let Some(dst_local) = first_arg_local(args) {
                        let owners: Vec<Local> = state.owners_of(dst_local).collect();
                        for owner in owners {
                            state.buf_written.insert(owner);
                        }
                    }
                } else if is_global_ptr_copy_to_second_arg(&path) {
                    // Global ptr::copy(src, dst, count) and ptr::copy_nonoverlapping:
                    // dst is arg[1] (not self). Set buf_written for dst's owners.
                    if let Some(dst_local) = args.get(1).and_then(|a| operand_local(&a.node)) {
                        let owners: Vec<Local> = state.owners_of(dst_local).collect();
                        for owner in owners {
                            state.buf_written.insert(owner);
                        }
                    }
                } else if is_ptr_pure_read(&path) {
                    // Pure pointer reads (is_null, is_aligned, addr, etc.) don't consume
                    // the pointer — skip escaping so tracked objects stay visible.
                } else {
                    // Truly unknown call: escape tracked raw-pointer args, clear dest.
                    escape_raw_ptr_args(state, body, args);
                }
                state.local_proto.remove(&dest);
                state.init.remove(&dest);
                state.buf_written.remove(&dest);
                state.lt_facts.remove(&dest);
                state.ge_facts.remove(&dest);
                state.le_facts.remove(&dest);
                state.gt_facts.remove(&dest);
                state.bounded.remove(&dest);
                state.bounded_or_eq.remove(&dest);
            }
            // Type-level invariants on the return value: e.g. a function returning
            // NonZeroUsize gives a free nonzero fact; a u8 return is always ≤ 255.
            enforce_type_facts(state, tcx, dest, body.local_decls[dest].ty);
            // `NonZero::get(n)` returns the inner integer, which carries the
            // receiver's invariant (`n.get() != 0`). Exact item: a user
            // `NonZeroCounter::get` proves nothing.
            if path.is("std::num::NonZero::get") {
                state.nonzero.insert(dest);
            }
            // as_ptr()/as_mut_ptr()/as_non_null_ptr() always return a non-null pointer
            // (containers use a dangling pointer for zero-capacity, but never null).
            // This lets NonNull::new_unchecked(vec.as_mut_ptr()) be suppressed.
            // By convention, not by item: container `as_ptr`-style accessors.
            if path.name_in(&[
                "as_ptr",
                "as_mut_ptr",
                "as_non_null_ptr",
                "as_non_null_slice",
                "as_non_null",
            ]) {
                state.nonzero.insert(dest);
            }
            // NonNull::dangling() creates a well-typed non-null sentinel pointer
            // (value = align_of::<T>()). It is provably non-null and commonly used
            // as the empty-collection sentinel (e.g. Vec's zero-capacity internal ptr).
            // Suppress nonnull_new_unchecked for locals derived from dangling().
            if path.is_any(&["std::ptr::NonNull::dangling", "std::ptr::dangling", "std::ptr::dangling_mut"]) {
                state.nonzero.insert(dest);
            }
            // Layout::from_size_align_unchecked(size, _) where size ∈ mul_overflow:
            // mark the resulting Layout as layout_overflow so that alloc(layout)
            // call sites can also fire alloc_size_overflow.
            if path.is_method(
                "std::alloc::Layout",
                &["from_size_align_unchecked", "from_size_alignment_unchecked"],
            )
                && args.first().and_then(|a| match &a.node {
                    Operand::Move(p) | Operand::Copy(p) if p.projection.is_empty() => {
                        Some(state.mul_overflow.contains(&p.local))
                    }
                    _ => None,
                }).unwrap_or(false)
            {
                state.layout_overflow.insert(dest);
            }
        }

        TerminatorKind::Yield { resume_arg, .. } if !resume_arg.is_indirect() => {
            state.forget_signed_value(resume_arg.local);
            keep_type_facts_only(state, tcx, body, resume_arg.local);
        }
        TerminatorKind::InlineAsm { operands, .. } => {
            for operand in operands.iter() {
                if let InlineAsmOperand::Out { place: Some(place), .. }
                | InlineAsmOperand::InOut { out_place: Some(place), .. } = operand
                    && !place.is_indirect()
                {
                    stop_tracking(state, tcx, body, place.local);
                }
            }
            state.signed_ranges.clear();
            state.signed_comparisons.clear();
        }
        TerminatorKind::Assert { cond, expected, .. } => {
            if let Operand::Move(p) | Operand::Copy(p) = cond {
                if p.projection.is_empty() {
                    let cond_local = p.local;
                    if *expected {
                        // assert(cond, true) — cond was proven true.
                        // lhs < rhs → lhs is strictly bounded
                        if let Some(&lhs) = state.lt_facts.get(&cond_local) {
                            state.bounded.insert(lhs);
                        }
                        // lhs <= rhs → lhs is bounded-or-equal
                        if let Some(&lhs) = state.le_facts.get(&cond_local) {
                            state.bounded_or_eq.insert(lhs);
                        }
                    } else {
                        // assert(cond, false) — cond was proven false.
                        // NOT (lhs >= rhs) → lhs < rhs → strictly bounded
                        if let Some(&lhs) = state.ge_facts.get(&cond_local) {
                            state.bounded.insert(lhs);
                        }
                        // NOT (lhs > rhs) → lhs <= rhs → bounded-or-equal
                        if let Some(&lhs) = state.gt_facts.get(&cond_local) {
                            state.bounded_or_eq.insert(lhs);
                        }
                    }
                }
            }
        }

        TerminatorKind::Drop { place, .. } => {
            if place.projection.is_empty() {
                let local = place.local;
                // RAII drop: consume all protocol instances tracked for this local.
                let proto_ids = state.local_proto.remove(&local).unwrap_or_default();
                for proto_id in proto_ids {
                    state.typestate.insert(proto_id, ProtocolState::Consumed);
                }
                // Don't remove from heap: RawOwned objects dropped here are leaks,
                // and the checker needs to see them at Return.
                state.points_to.remove(&local);
                state.init.remove(&local);
                state.buf_written.remove(&local);
            }
        }

        _ => {}
    }
}

// ── helpers ──────────────────────────────────────────────────────────────────

/// Is `local` a reference-typed parameter (`&self` / `&mut self`-style)? Such
/// parameters are the "owners" whose interior a returned pointer may alias.
/// By-value (owned) params are excluded — those are the consume pattern.
pub fn is_reference_param<'tcx>(body: &Body<'tcx>, local: Local) -> bool {
    let idx = local.as_usize();
    idx >= 1
        && idx <= body.arg_count
        && matches!(body.local_decls[local].ty.kind(), TyKind::Ref(..))
}

/// Is `local` any parameter (by-value or by-reference)?
fn is_param<'tcx>(body: &Body<'tcx>, local: Local) -> bool {
    let idx = local.as_usize();
    idx >= 1 && idx <= body.arg_count
}

/// Break owner-aliases reachable through a call's arguments. An argument that
/// is itself an owner (passed e.g. as `&mut self`), or that aliases an owner's
/// interior (a reborrow handed to the callee), lets the callee reassign that
/// owner's field — so any alias to it is conservatively dropped.
fn invalidate_owner_args<'tcx>(
    state: &mut BlockState,
    body: &Body<'tcx>,
    args: &[rustc_span::Spanned<Operand<'tcx>>],
    skip_arg: Option<usize>,
) {
    let live_owners: std::collections::BTreeSet<Local> =
        state.owner_alias.values().flat_map(|s| s.iter().copied()).collect();
    let mut to_invalidate = std::collections::BTreeSet::new();
    for (i, arg) in args.iter().enumerate() {
        // Don't invalidate the argument the callee returns an alias of — an
        // accessor does not reassign what it hands back.
        if Some(i) == skip_arg {
            continue;
        }
        if let Operand::Move(p) | Operand::Copy(p) = &arg.node {
            // Only a mutable reference argument can reassign the owner's field;
            // a shared borrow leaves it intact and must not break aliases.
            if !is_mutable_ref_ty(body.local_decls[p.local].ty) {
                continue;
            }
            let l = p.local;
            to_invalidate.extend(state.owners_of(l));
            if live_owners.contains(&l) {
                to_invalidate.insert(l);
            }
        }
    }
    for o in to_invalidate {
        state.invalidate_owner(o);
    }
}

/// `&mut T` — the only argument shape through which a callee can reassign the
/// owner's field (a `*mut` value passed by value cannot).
fn is_mutable_ref_ty<'tcx>(ty: rustc_middle::ty::Ty<'tcx>) -> bool {
    matches!(ty.kind(), TyKind::Ref(_, _, rustc_middle::ty::Mutability::Mut))
}

/// `Vec`/`String` methods that may reallocate (and thus move) the backing
/// buffer, invalidating any raw pointer previously taken into it. Restricted to
/// Vec/String so unrelated `push`/`insert` (e.g. on maps) are not matched.
pub fn is_reallocating_method(item: &Item<'_>) -> bool {
    item.name_in(&[
        "reserve",
        "reserve_exact",
        "try_reserve",
        "try_reserve_exact",
        "shrink_to_fit",
        "shrink_to",
        "into_boxed_slice",
        "push",
        "push_str",
        "insert",
        "append",
        "extend_from_slice",
        "resize",
        "resize_with",
        "extend_from_within",
        "insert_str",
    ]) && item.owner_in(&[VEC, STRING])
}

/// Recompute `owner_alias[dst]` from the assigned rvalue. A pointer aliases an
/// owner's interior when it is loaded by dereferencing a reference-typed
/// parameter (or a value already known to alias one), and that provenance
/// propagates through copies, casts, field projections and aggregates.
fn update_owner_alias<'tcx>(
    state: &mut BlockState,
    body: &Body<'tcx>,
    dst: Local,
    rvalue: &Rvalue<'tcx>,
) {
    // Aggregate (e.g. building the `(ptr, len, cap)` tuple): union operand owners.
    if let Rvalue::Aggregate(_, operands) = rvalue {
        let mut owners = std::collections::BTreeSet::new();
        for op in operands.iter() {
            if let Some(l) = operand_local(op) {
                owners.extend(state.owners_of(l));
            }
        }
        if owners.is_empty() {
            state.owner_alias.remove(&dst);
        } else {
            state.owner_alias.insert(dst, owners);
        }
        return;
    }

    let place = match rvalue {
        Rvalue::Use(Operand::Copy(p) | Operand::Move(p), _) => Some(p),
        Rvalue::Ref(_, _, p) => Some(p),
        Rvalue::RawPtr(_, p) => Some(p),
        Rvalue::Cast(_, Operand::Copy(p) | Operand::Move(p), _) => Some(p),
        _ => None,
    };
    let Some(place) = place else {
        state.owner_alias.remove(&dst);
        return;
    };
    let root = place.local;
    let has_deref = place.projection.iter().any(|e| matches!(e, ProjectionElem::Deref));
    let has_field = place.projection.iter().any(|e| matches!(e, ProjectionElem::Field(..)));
    // Only pointer-like types (raw pointer, reference, struct/enum — e.g. NonNull)
    // can alias a buffer. Never track integer, float, bool, or char locals: reading
    // a `len: usize` field via `*self` would otherwise spuriously get owner_alias.
    let dst_ty = body.local_decls[dst].ty;
    if matches!(dst_ty.kind(), TyKind::Int(..) | TyKind::Uint(..) | TyKind::Float(..) | TyKind::Bool | TyKind::Char) {
        state.owner_alias.remove(&dst);
        return;
    }

    let owners: std::collections::BTreeSet<Local> = if let Some(existing) = state.owner_alias.get(&root) {
        // Source is already owner-aliased — propagate through copy / field / deref.
        existing.clone()
    } else if has_deref && is_reference_param(body, root) {
        // Dereferencing a reference parameter yields a pointer into its interior.
        std::iter::once(root).collect()
    } else if has_field && is_param(body, root) {
        // Reading a field of a by-value parameter (e.g. `let p = self.pointer`
        // where `self` is taken by value): the field handle aliases the
        // parameter's buffer. Only meaningful for pointer-typed fields, but the
        // type guard above already excludes integers/booleans/floats.
        std::iter::once(root).collect()
    } else {
        std::collections::BTreeSet::new()
    };
    if owners.is_empty() {
        state.owner_alias.remove(&dst);
    } else {
        state.owner_alias.insert(dst, owners);
    }
}

/// Track which concrete fn a fn-pointer local was reified from, so an indirect
/// call through it can be resolved. Established by a `ReifyFnPointer` cast of a
/// fn item; propagated through plain copies/moves; cleared otherwise.
fn update_fn_ptr_target<'tcx>(state: &mut BlockState, dst: Local, rvalue: &Rvalue<'tcx>) {
    match rvalue {
        Rvalue::Cast(CastKind::PointerCoercion(PointerCoercion::ReifyFnPointer(_), _), op, _) => {
            if let Some((did, _)) = op.const_fn_def() {
                state.fn_ptr_targets.insert(dst, did);
            } else {
                state.fn_ptr_targets.remove(&dst);
            }
        }
        Rvalue::Use(Operand::Copy(p) | Operand::Move(p), _) if p.projection.is_empty() => {
            match state.fn_ptr_targets.get(&p.local).copied() {
                Some(did) => {
                    state.fn_ptr_targets.insert(dst, did);
                }
                None => {
                    state.fn_ptr_targets.remove(&dst);
                }
            }
        }
        _ => {
            state.fn_ptr_targets.remove(&dst);
        }
    }
}

/// Roots reachable through references carried by this value. Projection
/// paths are merged at the enclosing local, so these are write candidates only.
fn collection_write_targets<'tcx>(
    state: &BlockState,
    tcx: TyCtxt<'tcx>,
    body: &Body<'tcx>,
    rvalue: &Rvalue<'tcx>,
) -> BTreeSet<Local> {
    let mut targets = BTreeSet::new();
    let mut add_operand = |operand: &Operand<'tcx>| {
        if let Operand::Copy(place) | Operand::Move(place) = operand {
            if let Some(roots) = state.collection_write_targets.get(&place.local) {
                targets.extend(roots);
            }
            if matches!(place.ty(body, tcx).ty.kind(), TyKind::Ref(..) | TyKind::RawPtr(..)) {
                targets.insert(place.local);
            }
        }
    };
    match rvalue {
        Rvalue::Ref(_, _, place) | Rvalue::RawPtr(_, place) => {
            if let Some(roots) = state.collection_write_targets.get(&place.local) {
                targets.extend(roots);
            }
            targets.insert(place.local);
        }
        Rvalue::Use(operand, _) => add_operand(operand),
        Rvalue::Aggregate(_, operands) => operands.iter().for_each(add_operand),
        _ => {}
    }
    targets
}

/// An aggregate can preserve initialization facts if none of its fields gives
/// the callee writable access to a tracked root. Look through shared borrows:
/// a frozen pointee can still carry a raw pointer or other write capability.
fn is_read_only_call_argument<'tcx>(
    tcx: TyCtxt<'tcx>,
    typing_env: TypingEnv<'tcx>,
    ty: Ty<'tcx>,
    active_adts: &mut HashSet<DefId>,
    proven_read_only: &mut HashSet<Ty<'tcx>>,
) -> bool {
    if matches!(ty.kind(), TyKind::Adt(def, _) if active_adts.contains(&def.did())) {
        return false;
    }
    if proven_read_only.contains(&ty) {
        return true;
    }
    let read_only = match ty.kind() {
        TyKind::Ref(_, pointee, mutability) => !mutability.is_mut()
            && pointee.is_freeze(tcx, typing_env)
            && is_read_only_call_argument(tcx, typing_env, *pointee, active_adts, proven_read_only),
        TyKind::Adt(def, args) => {
            active_adts.insert(def.did());
            let read_only = def.all_fields().all(|field| {
                tcx.try_normalize_erasing_regions(typing_env, field.ty(tcx, *args))
                    .is_ok_and(|ty| {
                        is_read_only_call_argument(tcx, typing_env, ty, active_adts, proven_read_only)
                    })
            });
            active_adts.remove(&def.did());
            read_only
        }
        TyKind::Tuple(fields) => fields.iter().all(|field| {
            is_read_only_call_argument(tcx, typing_env, field, active_adts, proven_read_only)
        }),
        TyKind::Array(element, _) | TyKind::Slice(element) => {
            is_read_only_call_argument(tcx, typing_env, *element, active_adts, proven_read_only)
        }
        TyKind::Bool | TyKind::Char | TyKind::Int(_) | TyKind::Uint(_) | TyKind::Float(_)
        | TyKind::Str | TyKind::Never => true,
        _ => false,
    };
    // A failed proof may depend on the ancestors of this occurrence.
    if read_only {
        proven_read_only.insert(ty);
    }
    read_only
}

fn rvalue_local<'tcx>(rvalue: &Rvalue<'tcx>) -> Option<Local> {
    match rvalue {
        Rvalue::Use(op, _) => operand_local(op),
        _ => None,
    }
}

pub fn operand_local<'tcx>(op: &Operand<'tcx>) -> Option<Local> {
    match op {
        Operand::Move(p) | Operand::Copy(p) if p.projection.is_empty() => Some(p.local),
        _ => None,
    }
}

/// Extract the bits of an integer constant operand as a u64, or `None` if the
/// operand is not a constant, not an integer, or too large for u64. A negative
/// constant reads as a large value: use `const_order_bound` to order it.
pub fn const_u64(op: &Operand<'_>) -> Option<u64> {
    let Operand::Constant(c) = op else { return None };
    let si = c.const_.try_to_scalar_int()?;
    si.to_bits(si.size()).try_into().ok()
}

/// The constant an ordering comparison bounds a value by. `None` for a negative
/// one: the bound facts are `u64`, and a bound below zero says nothing there.
fn const_order_bound(op: &Operand<'_>) -> Option<u64> {
    let Operand::Constant(c) = op else { return None };
    let si = c.const_.try_to_scalar_int()?;
    if c.const_.ty().is_signed() && si.to_int(si.size()) < 0 {
        return None;
    }
    const_u64(op)
}

fn record_signed_comparison<'tcx>(
    state: &mut BlockState,
    body: &Body<'tcx>,
    dest: Local,
    op: BinOp,
    lhs: &Operand<'tcx>,
    rhs: &Operand<'tcx>,
) {
    let reversed = match op {
        BinOp::Lt => BinOp::Gt,
        BinOp::Le => BinOp::Ge,
        BinOp::Gt => BinOp::Lt,
        BinOp::Ge => BinOp::Le,
        _ => return,
    };
    let (local, op, constant) = match (lhs, rhs) {
        (_, Operand::Constant(c)) => (operand_local(lhs), op, c),
        (Operand::Constant(c), _) => (operand_local(rhs), reversed, c),
        _ => return,
    };
    if let Some(local) = local
        && matches!(body.local_decls[local].ty.kind(), TyKind::Int(_))
        && !state.signed_address_taken.contains(&local)
        && !state.signed_address_taken.contains(&dest)
        && let Some(value) = constant.const_.try_to_scalar_int()
    {
        state.signed_comparisons
            .insert(dest, (local, op, value.to_int(value.size())));
    }
}

/// Returns `true` if `op` is proven ≠ 0 in `state`: a nonzero integer constant
/// (`new_unchecked(5)`), or a plain local in the nonzero domain. Lets checkers
/// treat a literal argument the same as a guarded local.
pub fn operand_is_nonzero(state: &BlockState, op: &Operand<'_>) -> bool {
    if let Some(k) = const_u64(op) {
        return k != 0;
    }
    operand_local(op).is_some_and(|l| state.local_is_nonzero(l))
}

/// Refine `state` along the CFG edge from a `SwitchInt` terminator into `succ`,
/// using any comparison fact recorded for the switched-on discriminant.
///
/// A source-level `if idx <= len { ... }` lowers to a `Le` temporary feeding a
/// two-way `SwitchInt` (`[0 -> else, otherwise -> then]`) — NOT an `Assert`. The
/// `Assert` handler in `apply_terminator` only catches compiler-inserted bounds
/// checks; this catches user-written guards. On the `then` (otherwise/nonzero)
/// edge the comparison held, so `idx <= len` becomes a `bounded_or_eq` fact; on
/// the `else` (zero) edge the negation holds. The fact is only added on the
/// edge where it is true — `join_with` intersects `bounded`/`bounded_or_eq`, so
/// it correctly evaporates at any block that merges both edges.
///
/// A `match n { 0 => .., _ => .. }` switches on `n` itself: `n` is nonzero on
/// every edge that 0 does not take.
pub fn refine_switchint_edge<'tcx>(
    state: &mut BlockState,
    body: &Body<'tcx>,
    term: &Terminator<'tcx>,
    succ: BasicBlock,
) {
    let TerminatorKind::SwitchInt { discr, targets } = &term.kind else { return };
    let Some(discr_local) = operand_local(discr) else { return };
    forget_untracked_descriptions(state);

    // Only the canonical two-way bool switch from a comparison: value 0 is the
    // `false`/`else` edge, `otherwise` is the `true`/`then` edge. Bail on any
    // other shape (multi-value match, or `succ` reachable via both edges).
    let zero_target = targets.iter().find(|(v, _)| *v == 0).map(|(_, t)| t);
    let other_target = targets.otherwise();
    if succ != zero_target.unwrap_or(other_target)
        && matches!(body.local_decls[discr_local].ty.kind(), TyKind::Int(_) | TyKind::Uint(_))
        && !state.untracked.contains(&discr_local)
    {
        state.nonzero.insert(discr_local);
    }

    let is_true_edge = if succ == other_target && Some(succ) != zero_target {
        true
    } else if Some(succ) == zero_target && succ != other_target {
        false
    } else {
        return;
    };

    if let Some(&(local, op, value)) = state.signed_comparisons.get(&discr_local) {
        let (lo, hi) = state.signed_ranges.entry(local).or_insert((i128::MIN, i128::MAX));
        match (op, is_true_edge) {
            (BinOp::Lt, true) | (BinOp::Ge, false) => *hi = (*hi).min(value.saturating_sub(1)),
            (BinOp::Le, true) | (BinOp::Gt, false) => *hi = (*hi).min(value),
            (BinOp::Gt, true) | (BinOp::Le, false) => *lo = (*lo).max(value.saturating_add(1)),
            (BinOp::Ge, true) | (BinOp::Lt, false) => *lo = (*lo).max(value),
            _ => unreachable!("only ordering comparisons record signed bounds"),
        }
    }

    state.collection_bounds.comparison_edge(discr_local, is_true_edge);
    if is_true_edge {
        // Discriminant nonzero → the comparison held.
        if let Some(&lhs) = state.lt_facts.get(&discr_local) {
            state.bounded.insert(lhs);
        }
        if let Some(&lhs) = state.le_facts.get(&discr_local) {
            state.bounded_or_eq.insert(lhs);
        }
        // Collection-specific bounds: drain lt_for/le_for into index_bounded_for sets.
        if let Some(&(idx, coll)) = state.lt_for.get(&discr_local) {
            state.index_bounded_for.insert((idx, coll));
        }
        if let Some(&(idx, coll)) = state.le_for.get(&discr_local) {
            state.index_bounded_or_eq_for.insert((idx, coll));
        }
        if let Some(&coll) = state.spare_if_true.get(&discr_local) {
            state.has_spare.insert(coll);
        }
        if let Some(&coll) = state.full_if_true.get(&discr_local) {
            state.is_full.insert(coll);
        }
        // value-range: nonzero, finite, const bounds
        if let Some(&l) = state.nonzero_if_true.get(&discr_local) {
            state.nonzero.insert(l);
        }
        if let Some(&l) = state.finite_if_true.get(&discr_local) {
            state.finite.insert(l);
        }
        if let Some(&(l, k)) = state.const_lt.get(&discr_local) {
            // l < k → l ≤ k-1
            let ub = k.saturating_sub(1);
            let e = state.const_upper.entry(l).or_insert(u64::MAX);
            *e = (*e).min(ub);
        }
        if let Some(&(l, k)) = state.const_le.get(&discr_local) {
            let e = state.const_upper.entry(l).or_insert(u64::MAX);
            *e = (*e).min(k);
        }
        if let Some(&(l, k)) = state.const_gt.get(&discr_local) {
            // l > k → l ≥ k+1
            let lb = k.saturating_add(1);
            let e = state.const_lower.entry(l).or_insert(0);
            *e = (*e).max(lb);
        }
        if let Some(&(l, k)) = state.const_ge.get(&discr_local) {
            let e = state.const_lower.entry(l).or_insert(0);
            *e = (*e).max(k);
        }
        // `Ne(a, b)` true ⟹ a ≠ b.
        if let Some(&(a, b)) = state.ne_pair_if_true.get(&discr_local) {
            let pair = if a.index() <= b.index() { (a, b) } else { (b, a) };
            state.keys_are_ne.insert(pair);
        }
        // `Eq(a, b)` true ⟹ a == b.
        if let Some(&(a, b)) = state.eq_pair_if_true.get(&discr_local) {
            let pair = if a.index() <= b.index() { (a, b) } else { (b, a) };
            state.eq_locals.insert(pair);
        }
    } else {
        // Discriminant zero → the comparison was false (take the negation).
        if let Some(&lhs) = state.ge_facts.get(&discr_local) {
            state.bounded.insert(lhs);
        }
        if let Some(&lhs) = state.gt_facts.get(&discr_local) {
            state.bounded_or_eq.insert(lhs);
        }
        if let Some(&coll) = state.spare_if_false.get(&discr_local) {
            state.has_spare.insert(coll);
        }
        if let Some(&coll) = state.nonempty_if_false.get(&discr_local) {
            state.nonempty.insert(coll);
        }
        if let Some(&coll) = state.full_if_false.get(&discr_local) {
            state.is_full.insert(coll);
        }
        // value-range negations
        if let Some(&l) = state.nonzero_if_false.get(&discr_local) {
            state.nonzero.insert(l);
        }
        if let Some(&l) = state.nan_if_true.get(&discr_local) {
            // NOT is_nan → finite
            state.finite.insert(l);
        }
        // NOT(l < k) → l ≥ k
        if let Some(&(l, k)) = state.const_lt.get(&discr_local) {
            let e = state.const_lower.entry(l).or_insert(0);
            *e = (*e).max(k);
        }
        // NOT(l ≤ k) → l > k → l ≥ k+1
        if let Some(&(l, k)) = state.const_le.get(&discr_local) {
            let lb = k.saturating_add(1);
            let e = state.const_lower.entry(l).or_insert(0);
            *e = (*e).max(lb);
        }
        // NOT(l > k) → l ≤ k
        if let Some(&(l, k)) = state.const_gt.get(&discr_local) {
            let e = state.const_upper.entry(l).or_insert(u64::MAX);
            *e = (*e).min(k);
        }
        // NOT(l ≥ k) → l < k → l ≤ k-1
        if let Some(&(l, k)) = state.const_ge.get(&discr_local) {
            let ub = k.saturating_sub(1);
            let e = state.const_upper.entry(l).or_insert(u64::MAX);
            *e = (*e).min(ub);
        }
        // `Eq(a, b)` false ⟹ a ≠ b.
        if let Some(&(a, b)) = state.eq_pair_if_true.get(&discr_local) {
            let pair = if a.index() <= b.index() { (a, b) } else { (b, a) };
            state.keys_are_ne.insert(pair);
        }
        // `Ne(a, b)` false ⟹ a == b.
        if let Some(&(a, b)) = state.ne_pair_if_true.get(&discr_local) {
            let pair = if a.index() <= b.index() { (a, b) } else { (b, a) };
            state.eq_locals.insert(pair);
        }
    }
}

/// Record a spare-capacity fact from a `len`/`capacity` comparison feeding a
/// guard. `cap_first` says `op1` is the capacity side (`op2` the len side);
/// otherwise `op1` is the len side. When `on_true`, the collection is proven to
/// have spare capacity if the comparison is TRUE (`spare_if_true`); otherwise
/// when it is FALSE (`spare_if_false`, e.g. an early-return guard). Only fires
/// when both operands resolve to `len()`/`capacity()` calls on the SAME
/// collection, so unrelated comparisons never mark anything spare.
fn record_spare<'tcx>(
    state: &mut BlockState,
    dst: Local,
    op1: &Operand<'tcx>,
    op2: &Operand<'tcx>,
    on_true: bool,
    cap_first: bool,
) {
    let (Some(a), Some(b)) = (operand_local(op1), operand_local(op2)) else { return };
    let (len_l, cap_l) = if cap_first { (b, a) } else { (a, b) };
    let (Some(&cl), Some(&cc)) = (state.len_of.get(&len_l), state.cap_of.get(&cap_l)) else {
        return;
    };
    if cl != cc {
        return;
    }
    if on_true {
        state.spare_if_true.insert(dst, cl);
    } else {
        state.spare_if_false.insert(dst, cl);
    }
}

/// Record a "collection is full" fact from a `len == capacity` comparison.
/// Equality is symmetric, so either operand order (`len==cap` or `cap==len`)
/// is accepted. When `on_true`, the collection is full if the comparison is
/// TRUE (`full_if_true`); otherwise on the FALSE edge (`full_if_false`, e.g. an
/// early-return `if len != cap { return }`). Only fires when both operands
/// resolve to `len()`/`capacity()` calls on the SAME collection.
fn record_full<'tcx>(
    state: &mut BlockState,
    dst: Local,
    op1: &Operand<'tcx>,
    op2: &Operand<'tcx>,
    on_true: bool,
) {
    let (Some(a), Some(b)) = (operand_local(op1), operand_local(op2)) else { return };
    // Accept (len, cap) or (cap, len).
    let coll = match (state.len_of.get(&a), state.cap_of.get(&b)) {
        (Some(&cl), Some(&cc)) if cl == cc => Some(cl),
        _ => match (state.cap_of.get(&a), state.len_of.get(&b)) {
            (Some(&cc), Some(&cl)) if cl == cc => Some(cl),
            _ => None,
        },
    };
    let Some(coll) = coll else { return };
    if on_true {
        state.full_if_true.insert(dst, coll);
    } else {
        state.full_if_false.insert(dst, coll);
    }
}

/// Extract the Local from the first call argument, requiring no projections.
/// Use for `from_raw` — the raw pointer must be a plain local.
pub fn first_arg_local<'tcx>(
    args: &[rustc_span::Spanned<Operand<'tcx>>],
) -> Option<Local> {
    args.first().and_then(|a| operand_local(&a.node))
}

/// Extract the field index of the last `Field` element in `projection` for
/// "simple" field paths: at most one leading Deref, then Field/Index/Downcast only.
/// Returns `None` if the projection contains a nested Deref (pointer-chase through
/// a field) — those are too complex to track with flat field_owned keys.
pub fn last_simple_field_idx<'tcx>(
    projection: &[ProjectionElem<Local, rustc_middle::ty::Ty<'tcx>>],
) -> Option<u32> {
    // A nested Deref after position 0 means we're following a pointer stored in
    // a field — bail out rather than conflating different pointer levels.
    if projection.iter().enumerate().any(|(i, e)| i > 0 && matches!(e, ProjectionElem::Deref)) {
        return None;
    }
    projection.iter().rev().find_map(|e| {
        if let ProjectionElem::Field(f, _) = e { Some(f.as_u32()) } else { None }
    })
}

/// If `place` is a direct user-defined union field access — `union_local.field_N`
/// or `(*ptr_to_union).field_N` — return `(local, field_idx)` for use as the
/// `active_variant` domain key. Excludes stdlib unions (MaybeUninit, ManuallyDrop,
/// etc.) and nested accesses (struct.union_field.inner_field).
pub fn direct_union_field_access<'tcx>(
    place: rustc_middle::mir::Place<'tcx>,
    body: &Body<'tcx>,
    tcx: TyCtxt<'tcx>,
) -> Option<(Local, u32)> {
    let base_ty = body.local_decls[place.local].ty;
    // Accept: the local IS a union, or it's a raw/shared pointer to a union.
    // Reject anything deeper (struct containing a union, etc.).
    let union_adt = match base_ty.kind() {
        TyKind::Adt(adt, _) if adt.is_union() => *adt,
        TyKind::RawPtr(inner, _) => match inner.kind() {
            TyKind::Adt(adt, _) if adt.is_union() => *adt,
            _ => return None,
        },
        TyKind::Ref(_, inner, _) => match inner.kind() {
            TyKind::Adt(adt, _) if adt.is_union() => *adt,
            _ => return None,
        },
        _ => return None,
    };
    // Suppress stdlib unions (MaybeUninit, ManuallyDrop, RawWaker vtable, etc.).
    let krate = tcx.crate_name(union_adt.did().krate);
    if matches!(krate.as_str(), "core" | "alloc" | "std") {
        return None;
    }
    // Projection must resolve to a single field via last_simple_field_idx:
    // [Field(idx)] or [Deref, Field(idx)]. Nested projections are rejected there.
    let field_idx = last_simple_field_idx(place.projection.as_ref())?;
    Some((place.local, field_idx))
}

/// Extract the **base** Local from the first call argument, accepting projections.
/// Use for `mem::forget` where `mem::forget(container.field)` is valid.
pub fn first_arg_base_local<'tcx>(
    args: &[rustc_span::Spanned<Operand<'tcx>>],
) -> Option<Local> {
    args.first().and_then(|a| match &a.node {
        Operand::Move(p) | Operand::Copy(p) => Some(p.local),
        _ => None,
    })
}

/// Lock / epoch guard types. Used to detect when a guard received as a
/// function parameter is forgotten.
const GUARD_TYPES: &[&str] = &[
    "std::sync::MutexGuard",
    "std::sync::RwLockReadGuard",
    "std::sync::RwLockWriteGuard",
    "std::sync::MappedMutexGuard",
    "std::sync::MappedRwLockReadGuard",
    "std::sync::MappedRwLockWriteGuard",
    "std::sync::ReentrantLockGuard",
    "lock_api::MutexGuard",
    "lock_api::MappedMutexGuard",
    "lock_api::ArcMutexGuard",
    "lock_api::RwLockReadGuard",
    "lock_api::RwLockWriteGuard",
    "lock_api::RwLockUpgradableReadGuard",
    "lock_api::MappedRwLockReadGuard",
    "lock_api::MappedRwLockWriteGuard",
    "lock_api::ReentrantMutexGuard",
    "lock_api::MappedReentrantMutexGuard",
    "spin::MutexGuard",
    "spin::RwLockReadGuard",
    "spin::RwLockWriteGuard",
    "spin::RwLockUpgradableGuard",
    "crossbeam_epoch::Guard",
];

/// Returns `true` if `ty` (or the referent of a reference) is a lock or epoch
/// guard type.
fn is_guard_type<'tcx>(tcx: TyCtxt<'tcx>, ty: rustc_middle::ty::Ty<'tcx>) -> bool {
    let ty = match ty.kind() {
        TyKind::Ref(_, inner, _) => *inner,
        _ => ty,
    };
    items::ty_is_any(tcx, ty, GUARD_TYPES)
}

/// Escape any tracked locals passed as raw pointers to an opaque call.
fn escape_raw_ptr_args<'tcx>(
    state: &mut BlockState,
    body: &Body<'tcx>,
    args: &[rustc_span::Spanned<Operand<'tcx>>],
) {
    for arg in args {
        if let Some(local) = operand_local(&arg.node) {
            let ty = body.local_decls[local].ty;
            if matches!(ty.kind(), TyKind::RawPtr(..)) || state.points_to.contains_key(&local) {
                state.escape_local(local);
            }
        }
    }
}

// ── predicate helpers ─────────────────────────────────────────────────────────

/// Types whose `into_raw`-family methods hand ownership out as a raw pointer.
/// Std sequence types whose `is_empty()` is `len() == 0` (feeds `nonempty`).
const STD_SEQUENCES: &[&str] = &[items::SLICE, items::STR, VEC, STRING, "std::collections::VecDeque"];

const RAW_OWNERS: &[&str] = &[BOX, ARC, RC, VEC, STRING, THREAD, RC_WEAK, ARC_WEAK, CSTRING];

/// Pointer and `NonNull` methods named `cast*` (identity on the address).
pub const PTR_CASTS: &[&str] =
    &["cast", "cast_mut", "cast_const", "cast_uninit", "cast_init", "cast_array"];

pub fn is_into_raw(item: &Item<'_>) -> bool {
    let into_raw_names = [
        "into_raw",
        "into_raw_with_allocator",
        "into_non_null",
        "into_raw_parts",
        "into_raw_parts_with_alloc",
        "into_raw_parts_with_allocator",
    ];
    let into_raw = item.name_in(&into_raw_names)
        && (item.owner_in(RAW_OWNERS) || item.crate_is("triomphe"));
    // Raw allocator alloc: `alloc::alloc` / `alloc::alloc_zeroed` return a
    // freshly-owned *mut u8 that must be freed via `alloc::dealloc` exactly once.
    // Tracking these enables double-free and UAF detection for hand-rolled allocators.
    let raw_alloc = item.is_any(&[
        "std::alloc::alloc",
        "std::alloc::alloc_zeroed",
        "std::alloc::Allocator::allocate",
        "std::alloc::Allocator::allocate_zeroed",
        "allocator_api2::alloc::Allocator::allocate",
        "allocator_api2::alloc::Allocator::allocate_zeroed",
    ]) || item.is_extern_fn("__rust_alloc")
        || item.is_extern_fn("__rust_alloc_zeroed");
    into_raw || raw_alloc
}

/// Global `ptr::copy(src, dst, count)` and `ptr::copy_nonoverlapping(src, dst, count)`:
/// dst is arg[1] (not arg[0]). We don't escape dst and mark buf owners written.
pub fn is_global_ptr_copy_to_second_arg(item: &Item<'_>) -> bool {
    item.is_any(&["std::ptr::copy", "std::ptr::copy_nonoverlapping"])
}

/// Functions that write through their first (dst) raw-pointer argument but do NOT
/// consume the pointer itself. We skip escaping (the dst ptr is still valid after
/// the write) and additionally mark BufMut owners of dst as written.
pub fn is_ptr_write_to_first_arg(item: &Item<'_>) -> bool {
    // Only include methods where self/first-arg IS the destination being written to.
    // copy_to / copy_to_nonoverlapping: self is the SOURCE, not the destination — excluded.
    item.name_in(&[
        "write",
        "write_unaligned",
        "write_bytes",
        "copy_from",                 // dst = self
        "copy_from_nonoverlapping", // dst = self
    ]) && item.on_ptr_like()
}

/// Pure reads on raw pointers that don't move ownership or affect validity.
/// For these functions, we skip `escape_raw_ptr_args` so that the tracked
/// heap state remains accurate after a null-check or address query.
pub fn is_ptr_pure_read(item: &Item<'_>) -> bool {
    item.name_in(&[
        "is_null",
        "is_aligned",
        "is_aligned_to",
        "addr",
        "expose_provenance",
        "as_ptr", // immutable ptr view — no ownership transfer
        "guaranteed_ne",
        "guaranteed_eq",
        "align_offset",     // returns usize, no pointee access
        "offset_from",      // computes pointer distance, no pointee access
        "byte_offset_from",
        "sub_ptr", // unsigned offset_from variant
    ]) && item.on_ptr_like()
}

pub fn is_from_raw(item: &Item<'_>) -> bool {
    let direct = item.name_is("from_raw")
        && (item.owner_in(&[BOX, ARC, RC, RC_WEAK, ARC_WEAK, THREAD, CSTRING])
            || item.crate_is("triomphe"));
    let from_raw_in = item.is_method_of_any(&[BOX, ARC, RC], "from_raw_in");
    let from_non_null = item.is_method(BOX, &["from_non_null", "from_non_null_in"]);
    let vec_parts = (item.is_method(VEC, &["from_raw_parts", "from_raw_parts_in"]))
        || item.is_method(STRING, &["from_raw_parts", "from_raw_parts_in"]);
    // triomphe's ThinArc::from_raw and from_raw_slice are ownership-reconstituting.
    let triomphe_thin = item.name_is("from_raw_slice") && item.crate_is("triomphe");
    // Raw allocator dealloc: when a tracked pointer (from into_raw) is cast to *mut u8
    // and passed to alloc::dealloc or Allocator::deallocate, that constitutes a free
    // of the tracked allocation.
    let raw_dealloc = item.is_any(&[
        "std::alloc::dealloc",
        "std::alloc::Allocator::deallocate",
        "allocator_api2::alloc::Allocator::deallocate",
    ])
        || item.is_extern_fn("__rust_dealloc");
    direct || from_raw_in || from_non_null || vec_parts || raw_dealloc || triomphe_thin
}

pub fn is_mem_forget(item: &Item<'_>) -> bool {
    item.is("std::mem::forget")
}

/// Returns `true` for raw allocator `realloc` calls — the old pointer is consumed
/// (like `dealloc`) AND the return value is a fresh raw-owned allocation (like `alloc`).
pub fn is_raw_realloc(item: &Item<'_>) -> bool {
    item.is_any(&[
        "std::alloc::realloc",
        "std::alloc::Allocator::grow",
        "std::alloc::Allocator::grow_zeroed",
        "std::alloc::Allocator::shrink",
        "allocator_api2::alloc::Allocator::grow",
        "allocator_api2::alloc::Allocator::grow_zeroed",
        "allocator_api2::alloc::Allocator::shrink",
    ]) || item.is_extern_fn("__rust_realloc")
}

/// Matches `ptr::read`, `ptr::read_unaligned`, and the inherent method forms on
/// `*const T`, `*mut T`, and `NonNull<T>`. Excludes `read_volatile` — it is used
/// for hardware I/O and not for ownership-transfer patterns.
pub fn is_ptr_read(item: &Item<'_>) -> bool {
    item.is_any(&["std::ptr::read", "std::ptr::read_unaligned"])
        || (item.name_in(&["read", "read_unaligned"]) && item.on_ptr_like())
        // ManuallyDrop::new wraps a value without consuming its raw-pointer provenance;
        // ::take and ::into_inner are bitwise copies of the inner value — same aliasing
        // semantics as ptr::read. Two into_inner/take calls yield two owners of the same
        // allocation. We propagate points_to for all three so ownership tracks through.
        || item.is_method(MANUALLY_DROP, &["new", "take", "into_inner"])
}

pub fn is_epoch_pin(item: &Item<'_>) -> bool {
    item.is_any(&["crossbeam_epoch::pin", "crossbeam_epoch::LocalHandle::pin"])
}

/// Mutex-like types whose `lock`/`try_lock` returns a guard.
const LOCKS: &[&str] = &[
    "std::sync::Mutex",
    "std::sync::nonpoison::Mutex",
    "lock_api::Mutex",
    "lock_api::ReentrantMutex",
    "spin::Mutex",
    "spin::mutex::SpinMutex",
];

/// Matches lock *acquisition* methods on well-known sync primitives.
/// `::read` and `::write` are deliberately excluded — they are too ambiguous
/// with async RwLock types that return futures instead of guards.
pub fn is_lock_acquire(item: &Item<'_>) -> bool {
    item.name_in(&["lock", "try_lock", "lock_arc"]) && item.owner_in(LOCKS)
}

/// lock_api / spin `force_unlock*` (and spin's `force_*` RwLock releases are
/// handled by their checker).
pub fn is_force_unlock(item: &Item<'_>) -> bool {
    item.name_in(&[
        "force_unlock",
        "force_unlock_fair",
        "force_unlock_read",
        "force_unlock_write",
        "force_unlock_read_fair",
        "force_unlock_write_fair",
    ]) && item.crate_in(&["lock_api", "spin", "parking_lot"])
}

/// `crossbeam_epoch::Shared` dereferences.
pub fn is_shared_deref(item: &Item<'_>) -> bool {
    item.is_method("crossbeam_epoch::Shared", &["deref", "deref_mut", "as_ref"])
}

/// Returns `true` for `MaybeUninit` constructors whose RETURN VALUE is the initialized
/// MaybeUninit: `new(val)` and `zeroed()`. Does NOT include `write(&mut self, val)`
/// because that returns `&mut T`, not `MaybeUninit<T>` — the write() case is handled
/// separately via `ref_base` to mark the underlying MaybeUninit local as initialized.
pub fn is_maybe_uninit_init(item: &Item<'_>) -> bool {
    item.is_method(MAYBE_UNINIT, &["new", "zeroed"])
}

/// Returns `true` for `MaybeUninit::write(&mut self, val) -> &mut T` — mutates self
/// in place. The init fact must be applied to the receiver (via ref_base), not dest.
pub fn is_maybe_uninit_write(item: &Item<'_>) -> bool {
    item.is_method(MAYBE_UNINIT, &["write"])
}

/// Returns `true` for `MaybeUninit::as_mut_ptr(&mut self) -> *mut T` — the returned
/// pointer points into the MaybeUninit's value slot.
pub fn is_maybe_uninit_as_mut_ptr(item: &Item<'_>) -> bool {
    item.is_method(MAYBE_UNINIT, &["as_mut_ptr"])
}

/// Returns `true` for `BufMut` write methods that guarantee bytes are written before advancing.
pub fn is_buf_write(item: &Item<'_>) -> bool {
    const PUTS: &[&str] = &[
        "put_slice", "put_bytes", "put", "put_u8", "put_i8", "put_u16", "put_u16_le",
        "put_u16_ne", "put_i16", "put_i16_le", "put_i16_ne", "put_u32", "put_u32_le",
        "put_u32_ne", "put_i32", "put_i32_le", "put_i32_ne", "put_u64", "put_u64_le",
        "put_u64_ne", "put_i64", "put_i64_le", "put_i64_ne", "put_f32", "put_f32_le",
        "put_f32_ne", "put_f64", "put_f64_le", "put_f64_ne",
    ];
    item.name_in(PUTS) && item.owner_is("bytes::BufMut")
}

/// `MaybeUninit` methods (and the `[MaybeUninit<T>]` slice methods) that
/// assert the value is initialized.
pub const ASSUME_INIT: &[&str] = &[
    "assume_init",
    "assume_init_ref",
    "assume_init_mut",
    "assume_init_read",
    "assume_init_drop",
    "array_assume_init",
    "slice_assume_init_ref",
    "slice_assume_init_mut",
];

/// Returns `true` for `MaybeUninit::assume_init` and related consuming variants.
pub fn is_maybe_uninit_assume_init(item: &Item<'_>) -> bool {
    item.name_in(ASSUME_INIT) && item.owner_in(&[MAYBE_UNINIT, "<[std::mem::MaybeUninit]>"])
}

/// Returns `true` for I/O handle ownership-extraction calls: `into_raw_fd`,
/// `into_raw_socket`, `into_raw_handle`. The result is a raw integer that is the
/// SOLE owner of the underlying OS handle.
pub fn is_into_raw_fd(item: &Item<'_>) -> bool {
    item.is_any_or_impl(&[
        "?std::os::fd::IntoRawFd::into_raw_fd",
        "?std::os::windows::io::IntoRawSocket::into_raw_socket",
        "?std::os::windows::io::IntoRawHandle::into_raw_handle",
    ])
}

/// Returns `true` for calls that reconstitute a Rust-owned I/O type from a raw
/// integer: `from_raw_fd`, `from_raw_socket`, `from_raw_handle`, and
/// `borrow_raw` on `BorrowedFd`/`BorrowedSocket`.
pub fn is_from_raw_fd_call(item: &Item<'_>) -> bool {
    item.is_any_or_impl(&[
        "?std::os::fd::FromRawFd::from_raw_fd",
        "?std::os::fd::BorrowedFd::borrow_raw",
        "?std::os::windows::io::FromRawSocket::from_raw_socket",
        "?std::os::windows::io::FromRawHandle::from_raw_handle",
        "?std::os::windows::io::HandleOrInvalid::from_raw_handle",
        "?std::os::windows::io::HandleOrNull::from_raw_handle",
        "?std::os::windows::io::BorrowedSocket::borrow_raw",
        "?std::os::windows::io::BorrowedHandle::borrow_raw",
    ])
}

// ── Type-level semantic analysis helpers ─────────────────────────────────────

/// Inclusive numeric bounds. Keep the upper bound unsigned so `u128::MAX`
/// remains distinct from `i128::MAX`.
fn integer_cast_bounds(ty: Ty<'_>, bits: u64) -> Option<(i128, u128)> {
    match ty.kind() {
        TyKind::Int(_) => Some((i128::MIN >> (128 - bits), (i128::MAX >> (128 - bits)) as u128)),
        TyKind::Uint(_) => Some((0, u128::MAX >> (128 - bits))),
        TyKind::Bool => Some((0, 1)),
        TyKind::Char => Some((0, char::MAX as u128)),
        _ => None,
    }
}

fn integer_cast_preserves_value(
    state: &BlockState,
    src: Local,
    src_ty: Ty<'_>,
    dst_ty: Ty<'_>,
    src_bits: u64,
    dst_bits: u64,
) -> bool {
    let Some((source_min, source_max)) = integer_cast_bounds(src_ty, src_bits) else { return false };
    let Some((target_min, target_max)) = integer_cast_bounds(dst_ty, dst_bits) else { return false };
    if src_ty.is_signed() {
        let (guard_min, guard_max) = state.signed_ranges.get(&src).copied()
            .unwrap_or((i128::MIN, i128::MAX));
        let lower = source_min.max(guard_min);
        let upper = (source_max as i128).min(guard_max);
        lower <= upper && lower >= target_min && upper <= i128::try_from(target_max).unwrap_or(i128::MAX)
    } else {
        let upper = source_max.min(state.const_upper.get(&src).copied().map_or(u128::MAX, u128::from));
        upper <= target_max
    }
}

/// Maximum representable value for unsigned integer and bool types.
/// Used to derive unconditional upper bounds from a local's declared type.
pub fn uint_type_max(ty: Ty<'_>) -> Option<u64> {
    match ty.kind() {
        TyKind::Bool => Some(1),
        TyKind::Char => Some(0x10_FFFF), // max valid Unicode scalar value
        TyKind::Uint(UintTy::U8) => Some(u8::MAX as u64),
        TyKind::Uint(UintTy::U16) => Some(u16::MAX as u64),
        TyKind::Uint(UintTy::U32) => Some(u32::MAX as u64),
        TyKind::Uint(UintTy::U64 | UintTy::Usize) => Some(u64::MAX),
        _ => None,
    }
}

/// Returns true if the type structurally guarantees all values are nonzero:
/// `NonZero<T>` (and its `NonZeroU32`-style aliases) and `NonNull<T>`.
pub fn ty_is_nonzero<'tcx>(tcx: TyCtxt<'tcx>, ty: Ty<'tcx>) -> bool {
    items::ty_is_any(tcx, ty, &["std::num::NonZero", NON_NULL])
}

/// Apply unconditional type-level invariants to a local after any assignment.
/// Called from both `apply_statement` (rvalue assignments) and `apply_terminator`
/// (function call returns) so that type-guaranteed properties are always visible.
pub fn enforce_type_facts<'tcx>(
    state: &mut BlockState,
    tcx: TyCtxt<'tcx>,
    local: Local,
    ty: Ty<'tcx>,
) {
    if ty_is_nonzero(tcx, ty) {
        state.nonzero.insert(local);
    }
    if let Some(max_val) = uint_type_max(ty) {
        let e = state.const_upper.entry(local).or_insert(u64::MAX);
        *e = (*e).min(max_val);
    }
}

/// Seed the entry-block state with type-level invariants for function parameters.
/// A `NonZeroU32` parameter is provably nonzero on function entry; a `u8` parameter
/// has an unconditional upper bound of 255. This information would otherwise only
/// be available if the caller passes through a runtime guard.
pub fn seed_param_type_facts<'tcx>(
    state: &mut BlockState,
    tcx: TyCtxt<'tcx>,
    body: &Body<'tcx>,
) {
    for local in body.args_iter() {
        let ty = body.local_decls[local].ty;
        enforce_type_facts(state, tcx, local, ty);
    }
}

/// Whether the size exceeds the largest valid allocation size for the compilation target.
fn exceeds_target_isize_max(tcx: TyCtxt<'_>, size: u128) -> bool {
    exceeds_isize_max_for_bits(size, tcx.data_layout.pointer_size().bits())
}

fn exceeds_isize_max_for_bits(size: u128, bits: u64) -> bool {
    size > isize_max_for_bits(bits)
}

/// `isize::MAX` for a pointer width of `bits` bits.
fn isize_max_for_bits(bits: u64) -> u128 {
    (1u128 << (bits - 1)) - 1
}

#[cfg(test)]
mod isize_max_tests {
    use super::{exceeds_isize_max_for_bits, isize_max_for_bits};

    #[test]
    fn isize_max_follows_pointer_width() {
        assert_eq!(isize_max_for_bits(16), i16::MAX as u128);
        assert_eq!(isize_max_for_bits(32), (1u128 << 31) - 1);
        assert_eq!(isize_max_for_bits(64), i64::MAX as u128);
    }

    #[test]
    fn allocation_size_boundary_follows_pointer_width() {
        for (bits, limit) in [(32, i32::MAX as u128), (64, i64::MAX as u128)] {
            for (size, exceeds) in [(limit - 1, false), (limit, false), (limit + 1, true)] {
                assert_eq!(
                    exceeds_isize_max_for_bits(size, bits),
                    exceeds,
                    "{size} bytes on a {bits}-bit target"
                );
            }
        }
    }
}
