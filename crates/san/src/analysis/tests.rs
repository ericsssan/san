//! Tests for the abstract domains and MIR transfer functions.

use std::collections::BTreeSet;

use rustc_middle::mir::Local;

use super::object::{HeapState, InitState, ObjectId};
use super::precond::PrecondSummary;
use super::state::BlockState;
use super::typestate::ProtocolState;

fn l(i: u32) -> Local {
    Local::from_u32(i)
}

// ── small lattices ─────────────────────────────────────────────────────────

#[test]
fn heap_state_join_is_commutative_idempotent_and_conservative() {
    use HeapState::*;
    let all = [RawOwned, Reconstituted, MaybeFreed, Escaped];
    for a in all {
        assert_eq!(a.join(&a), a, "idempotent: {a:?}");
        for b in all {
            assert_eq!(a.join(&b), b.join(&a), "commutative: {a:?} {b:?}");
        }
    }
    // Owned on one path, freed on the other: may be freed.
    assert_eq!(RawOwned.join(&Reconstituted), MaybeFreed);
    // Escaped dominates: we no longer know who frees it.
    assert_eq!(MaybeFreed.join(&Escaped), Escaped);
    assert!(MaybeFreed.is_hazard());
    assert!(!RawOwned.is_hazard() && !Escaped.is_hazard());
}

#[test]
fn init_state_join_keeps_initialized_only_when_both_agree() {
    use InitState::*;
    assert_eq!(Initialized.join(&Initialized), Initialized);
    assert_eq!(Initialized.join(&Unknown), Unknown);
    assert_eq!(Unknown.join(&Initialized), Unknown);
}

#[test]
fn protocol_state_join_and_hazards() {
    use ProtocolState::*;
    assert_eq!(Active.join(&Active), Active);
    assert_eq!(Active.join(&Consumed), MaybeActive);
    assert_eq!(Forgotten.join(&Active), MaybeActive);
    assert!(Consumed.is_hazard() && MaybeActive.is_hazard());
    assert!(!Active.is_hazard() && !Forgotten.is_hazard());
}

#[test]
fn precond_summary_is_empty_only_without_requirements() {
    let mut p = PrecondSummary::default();
    assert!(p.is_empty());
    p.bounded_for_args = BTreeSet::from([(1, 0)]);
    assert!(!p.is_empty());
}

// ── BlockState join ────────────────────────────────────────────────────────

#[test]
fn join_with_self_reports_no_change() {
    let mut s = BlockState::default();
    s.nonzero.insert(l(1));
    s.const_upper.insert(l(2), 10);
    s.const_lower.insert(l(2), 3);
    s.len_of.insert(l(3), l(4));
    s.heap.insert(ObjectId(0), HeapState::RawOwned);
    let (joined, changed) = s.join_with(&s.clone());
    assert!(!changed);
    assert_eq!(joined, s);
}

#[test]
fn join_must_facts_intersect() {
    // nonzero / has_spare / nonempty hold after a merge only if they held on
    // every incoming path.
    let mut a = BlockState::default();
    a.nonzero.extend([l(1), l(2)]);
    a.nonempty.insert(l(5));
    a.has_spare.insert(l(6));
    let mut b = BlockState::default();
    b.nonzero.insert(l(2));
    let (j, changed) = a.join_with(&b);
    assert!(changed);
    assert!(!j.nonzero.contains(&l(1)));
    assert!(j.nonzero.contains(&l(2)));
    assert!(j.nonempty.is_empty());
    assert!(j.has_spare.is_empty());
}

#[test]
fn join_conditional_facts_union() {
    // cmp-result → subject maps are definitional (what a comparison means), so
    // they survive a merge from either side.
    let a = BlockState::default();
    let mut b = BlockState::default();
    b.nonzero_if_true.insert(l(7), l(1));
    let (j, changed) = a.join_with(&b);
    assert!(changed);
    assert_eq!(j.nonzero_if_true.get(&l(7)), Some(&l(1)));
}

#[test]
fn join_attributions_keep_only_agreeing_pairs() {
    // `n` is `v.len()` on one path and `w.len()` (or unattributed) on the
    // other: after the join it describes neither collection.
    let mut a = BlockState::default();
    a.len_of.insert(l(9), l(2));
    a.len_of.insert(l(10), l(2));
    a.len_of.insert(l(11), l(2));
    a.nonempty_if_false.insert(l(8), l(2));
    let mut b = BlockState::default();
    b.len_of.insert(l(9), l(3));
    b.len_of.insert(l(10), l(2));
    b.nonempty_if_false.insert(l(8), l(4));
    let (j, changed) = a.join_with(&b);
    assert!(changed);
    assert_eq!(j.len_of.get(&l(9)), None);
    assert_eq!(j.len_of.get(&l(10)), Some(&l(2)));
    assert_eq!(j.len_of.get(&l(11)), None);
    assert_eq!(j.nonempty_if_false.get(&l(8)), None);
}

#[test]
fn join_bounds_take_the_weaker_bound_on_shared_keys() {
    let mut a = BlockState::default();
    a.const_upper.insert(l(1), 5);
    a.const_upper.insert(l(2), 9);
    a.const_lower.insert(l(1), 3);
    let mut b = BlockState::default();
    b.const_upper.insert(l(1), 10);
    b.const_lower.insert(l(1), 1);
    let (j, _) = a.join_with(&b);
    assert_eq!(j.const_upper.get(&l(1)), Some(&10), "max of the upper bounds");
    assert_eq!(j.const_lower.get(&l(1)), Some(&1), "min of the lower bounds");
    assert_eq!(j.const_upper.get(&l(2)), None, "bound known on one path only");
}

#[test]
fn join_is_commutative_on_value_domains() {
    let mut a = BlockState::default();
    a.nonzero.extend([l(1), l(3)]);
    a.const_upper.insert(l(1), 4);
    a.const_lower.insert(l(1), 2);
    let mut b = BlockState::default();
    b.nonzero.extend([l(1), l(2)]);
    b.const_upper.insert(l(1), 8);
    b.const_lower.insert(l(1), 1);
    let (ab, _) = a.join_with(&b);
    let (ba, _) = b.join_with(&a);
    assert_eq!(ab.nonzero, ba.nonzero);
    assert_eq!(ab.const_upper, ba.const_upper);
    assert_eq!(ab.const_lower, ba.const_lower);
}

// ── widening ───────────────────────────────────────────────────────────────

#[test]
fn widen_drops_only_bounds_that_moved() {
    let mut prev = BlockState::default();
    prev.const_upper.insert(l(1), 3);
    prev.const_upper.insert(l(2), 100);
    prev.const_lower.insert(l(1), 1);
    let mut next = prev.clone();
    next.const_upper.insert(l(1), 4); // loop counter crept up
    next.nonzero.insert(l(5)); // non-numeric facts are untouched
    next.widen_bounds_from(&prev);
    assert_eq!(next.const_upper.get(&l(1)), None);
    assert_eq!(next.const_upper.get(&l(2)), Some(&100));
    assert_eq!(next.const_lower.get(&l(1)), Some(&1));
    assert!(next.nonzero.contains(&l(5)));
}

#[test]
fn widening_makes_a_counting_loop_converge() {
    // Model a loop head for `i = 0; loop { i += 1 }`: the back edge brings
    // `i ≤ k + 1` each time round. Without widening every join changes the
    // state (k = 0, 1, 2, ...); after one widening step the head is stable.
    let i = l(1);
    let mut head = BlockState::default();
    head.const_upper.insert(i, 0);
    let back_edge = |h: &BlockState| {
        let mut s = h.clone();
        if let Some(ub) = s.const_upper.get(&i).copied() {
            s.const_upper.insert(i, ub + 1);
        }
        s
    };
    let (mut joined, changed) = head.join_with(&back_edge(&head));
    assert!(changed && joined.const_upper.get(&i) == Some(&1), "bound grows without widening");
    joined.widen_bounds_from(&head);
    head = joined;
    let (again, changed) = head.join_with(&back_edge(&head));
    assert!(!changed, "fixpoint reached after widening");
    assert_eq!(again.const_upper.get(&i), None);
}

// ── value-range queries ────────────────────────────────────────────────────

#[test]
fn nonzero_from_guard_or_lower_bound() {
    let mut s = BlockState::default();
    assert!(!s.local_is_nonzero(l(1)));
    s.nonzero.insert(l(1));
    s.const_lower.insert(l(2), 1);
    s.const_lower.insert(l(3), 0);
    assert!(s.local_is_nonzero(l(1)));
    assert!(s.local_is_nonzero(l(2)));
    assert!(!s.local_is_nonzero(l(3)));
}

#[test]
fn ascii_needs_upper_bound_at_most_127() {
    let mut s = BlockState::default();
    s.const_upper.insert(l(1), 127);
    s.const_upper.insert(l(2), 128);
    assert!(s.local_is_ascii(l(1)));
    assert!(!s.local_is_ascii(l(2)));
    assert!(!s.local_is_ascii(l(3)));
}

#[test]
fn valid_scalar_excludes_the_surrogate_range() {
    let mut s = BlockState::default();
    // [0, 0xD7FF]: below the surrogates.
    s.const_upper.insert(l(1), 0xD7FF);
    // [0xE000, 0x10FFFF]: above the surrogates.
    s.const_lower.insert(l(2), 0xE000);
    s.const_upper.insert(l(2), 0x10FFFF);
    // [0, 0xD800]: touches the first surrogate.
    s.const_upper.insert(l(3), 0xD800);
    // [0xE000, 0x110000]: past the last scalar value.
    s.const_lower.insert(l(4), 0xE000);
    s.const_upper.insert(l(4), 0x110000);
    assert!(s.local_is_valid_scalar(l(1)));
    assert!(s.local_is_valid_scalar(l(2)));
    assert!(!s.local_is_valid_scalar(l(3)));
    assert!(!s.local_is_valid_scalar(l(4)));
    assert!(!s.local_is_valid_scalar(l(5)), "nothing known");
}

// ── collection facts ───────────────────────────────────────────────────────

#[test]
fn min_len_from_nonzero_len_lower_bound_or_is_empty() {
    let (v, w, len_v, len_w) = (l(1), l(2), l(10), l(11));
    let mut s = BlockState::default();
    assert_eq!(s.collection_min_len(v), 0);
    // `if v.len() != 0`
    s.len_of.insert(len_v, v);
    s.nonzero.insert(len_v);
    assert_eq!(s.collection_min_len(v), 1);
    // `if w.len() >= 3` (lower bound on a different collection's len)
    s.len_of.insert(len_w, w);
    s.const_lower.insert(len_w, 3);
    assert_eq!(s.collection_min_len(w), 3);
    assert_eq!(s.collection_min_len(v), 1, "w's bound does not leak to v");
    // `if !x.is_empty()`
    let x = l(3);
    s.nonempty.insert(x);
    assert_eq!(s.collection_min_len(x), 1);
}

#[test]
fn const_index_in_bounds_is_strict() {
    let (v, len_v) = (l(1), l(10));
    let mut s = BlockState::default();
    s.len_of.insert(len_v, v);
    s.const_lower.insert(len_v, 2);
    assert!(s.const_index_in_bounds(v, 0));
    assert!(s.const_index_in_bounds(v, 1));
    assert!(!s.const_index_in_bounds(v, 2), "index == min len may be out of bounds");
    assert!(!s.const_index_in_bounds(l(2), 0), "unknown collection");
}

#[test]
fn index_bounds_are_tied_to_their_collection() {
    let (i, a, b) = (l(1), l(2), l(3));
    let mut s = BlockState::default();
    s.index_bounded_for.insert((i, a));
    assert!(s.index_is_bounded_for(i, a));
    assert!(!s.index_is_bounded_for(i, b), "`if i < a.len()` says nothing about b");
}

#[test]
fn collection_invalidation_discards_only_affected_guards() {
    let (v, w, index, len, cap, lt, le, other_cmp) =
        (l(1), l(2), l(3), l(4), l(5), l(6), l(7), l(8));
    let mut s = BlockState::default();
    s.len_of.insert(len, v);
    s.cap_of.insert(cap, v);
    s.const_lower.insert(len, 2);
    s.lt_for.insert(lt, (index, v));
    s.le_for.insert(le, (index, v));
    s.le_for.insert(other_cmp, (index, w));
    s.index_bounded_for.insert((index, v));
    s.index_bounded_or_eq_for.extend([(index, v), (index, w)]);
    s.spare_if_true.insert(lt, v);
    s.full_if_false.insert(le, v);
    s.has_spare.insert(v);
    s.is_full.insert(v);

    assert!(s.index_is_bounded_for(index, v));
    assert!(s.index_is_bounded_or_eq_for(index, v));
    assert_eq!(s.collection_min_len(v), 2);

    let mut changed = s.clone();
    changed.forget_collection_facts(v);
    assert!(!changed.index_is_bounded_for(index, v));
    assert!(!changed.index_is_bounded_or_eq_for(index, v));
    assert_eq!(changed.collection_min_len(v), 0);
    assert_eq!(changed.local_lower_bound(len), Some(2));
    assert!(!changed.cap_of.contains_key(&cap));
    assert!(!changed.has_spare.contains(&v));
    assert!(!changed.is_full.contains(&v));

    let (joined, _) = s.join_with(&changed);
    assert!(!joined.lt_for.contains_key(&lt));
    assert!(!joined.le_for.contains_key(&le));
    assert!(!joined.spare_if_true.contains_key(&lt));
    assert!(!joined.full_if_false.contains_key(&le));
    assert!(joined.index_is_bounded_or_eq_for(index, w));
    assert_eq!(joined.le_for.get(&other_cmp), Some(&(index, w)));
}

#[test]
fn collection_invalidation_follows_possible_mutable_borrow_targets() {
    let (v, w, unrelated, borrow, index) = (l(1), l(2), l(3), l(4), l(5));
    let mut left = BlockState::default();
    left.index_bounded_for.extend([(index, v), (index, w), (index, unrelated)]);
    left.ref_base.insert(borrow, v);
    left.collection_write_targets.insert(borrow, BTreeSet::from([v]));
    let mut right = left.clone();
    right.ref_base.insert(borrow, w);
    right.collection_write_targets.insert(borrow, BTreeSet::from([w]));

    let (mut joined, _) = left.join_with(&right);
    assert_eq!(joined.deref_base(borrow), borrow);
    joined.forget_collection_facts_through(borrow);
    assert!(!joined.index_is_bounded_for(index, v));
    assert!(!joined.index_is_bounded_for(index, w));
    assert!(joined.index_is_bounded_for(index, unrelated));
}

#[test]
fn collection_invalidation_through_projected_assignment_and_aggregate_calls() {
    use rustc_driver::{Callbacks, Compilation};
    use rustc_interface::interface::{Compiler, Config};
    use rustc_middle::mir::{START_BLOCK, TerminatorKind};
    use rustc_middle::ty::TyCtxt;
    use rustc_session::config::Input;
    use rustc_span::FileName;

    use super::transfer::{apply_statement, apply_terminator};

    struct CheckTransfer(bool);

    impl Callbacks for CheckTransfer {
        fn config(&mut self, config: &mut Config) {
            config.input = Input::Str {
                name: FileName::Custom("collection_transfer.rs".into()),
                input: r"
                    pub fn projected(target: &mut Vec<u8>, previous: &mut Vec<u8>, _other: &Vec<u8>) {
                        let mut slot = (previous,);
                        slot.0 = target;
                        let stored = slot.0;
                        read(stored);
                        reset(stored);
                    }
                    pub fn aggregate(target: &mut Vec<u8>, _previous: &Vec<u8>, _other: &Vec<u8>) {
                        read(target);
                        reset_aggregate((target,));
                    }
                    fn reset_aggregate(v: (&mut Vec<u8>,)) { v.0.clear(); }
                    fn read(_: &Vec<u8>) {}
                    fn reset(v: &mut Vec<u8>) { v.clear(); }
                ".into(),
            };
        }

        fn after_analysis<'tcx>(&mut self, _: &Compiler, tcx: TyCtxt<'tcx>) -> Compilation {
            for name in ["projected", "aggregate"] {
                let def = tcx.hir_body_owners()
                    .find(|&def| tcx.item_name(def.to_def_id()).as_str() == name)
                    .expect("find transfer test function");
                let body = tcx.optimized_mir(def.to_def_id());
                let mut state = BlockState::default();
                let mut arguments = body.args_iter();
                let target = arguments.next().unwrap();
                let other = arguments.nth(1).unwrap();
                state.nonempty.extend([target, other]);

                let mut block = START_BLOCK;
                let mut calls = 0;
                loop {
                    let data = &body.basic_blocks[block];
                    for statement in &data.statements {
                        apply_statement(&mut state, tcx, body, statement);
                    }
                    let terminator = &data.terminator;
                    match &terminator.kind {
                        TerminatorKind::Call { target: Some(next), .. } => {
                            assert!(state.nonempty.contains(&target));
                            apply_terminator(&mut state, tcx, body, block, terminator, &Default::default());
                            calls += 1;
                            assert_eq!(
                                state.nonempty.contains(&target),
                                calls == 1,
                                "{name}: the read preserves the fact and the reset invalidates it",
                            );
                            assert!(state.nonempty.contains(&other));
                            block = *next;
                        }
                        TerminatorKind::Goto { target, .. } => block = *target,
                        TerminatorKind::Return => break,
                        kind => panic!("unexpected terminator: {kind:?}"),
                    }
                }
                assert_eq!(calls, 2);
            }
            self.0 = true;
            Compilation::Stop
        }
    }

    let sysroot = std::process::Command::new("rustc")
        .arg("--print=sysroot")
        .output()
        .expect("query pinned rustc sysroot");
    assert!(sysroot.status.success());
    let sysroot = String::from_utf8(sysroot.stdout).expect("rustc sysroot is UTF-8");
    let args = [
        "rustc".to_owned(),
        format!("--sysroot={}", sysroot.trim()),
        "--crate-type=lib".to_owned(),
        "-Zmir-opt-level=0".to_owned(),
        "collection_transfer.rs".to_owned(),
    ];
    let mut callbacks = CheckTransfer(false);
    rustc_driver::compiler_entrypoint(&args, &mut callbacks);
    assert!(callbacks.0, "rustc did not run collection transfer checks");
}

#[test]
fn multi_dimensional_index_needs_every_component_bounded() {
    let (idx, i, j) = (l(1), l(2), l(3));
    let mut s = BlockState::default();
    s.array_components.insert(idx, vec![i, j]);
    s.bounded.insert(i);
    assert!(!s.index_is_fully_bounded(idx));
    s.bounded.insert(j);
    assert!(s.index_is_fully_bounded(idx));
    s.array_components.insert(l(4), vec![]);
    assert!(!s.index_is_fully_bounded(l(4)), "empty aggregate proves nothing");
}

#[test]
fn equality_and_disequality_are_symmetric() {
    let (a, b, c, d) = (l(1), l(2), l(3), l(4));
    let mut s = BlockState::default();
    s.keys_are_ne.insert((a, b)); // canonical: lower index first
    assert!(s.locals_are_ne(a, b) && s.locals_are_ne(b, a));
    assert!(!s.locals_are_ne(a, c));
    s.eq_locals.insert((c, d));
    assert!(s.locals_are_eq(d, c));
    assert!(s.locals_are_eq(a, a));
    // A value-preserving cast of d is also equal to c.
    let e = l(5);
    s.cast_origin.insert(e, d);
    assert!(s.locals_are_eq(e, c));
}

#[test]
fn cast_equality_requires_the_source_range_to_fit() {
    use rustc_driver::{Callbacks, Compilation};
    use rustc_interface::interface::{Compiler, Config};
    use rustc_middle::mir::{RETURN_PLACE, Rvalue, START_BLOCK, StatementKind};
    use rustc_middle::ty::TyCtxt;
    use rustc_session::config::Input;
    use rustc_span::FileName;

    struct CheckCasts(bool);

    impl Callbacks for CheckCasts {
        fn config(&mut self, config: &mut Config) {
            config.input = Input::Str {
                name: FileName::Custom("cast_equality.rs".into()),
                input: r"
                    pub fn narrow(x: u16) -> u8 { x as u8 }
                    pub fn unsigned_to_signed(x: usize) -> isize { x as isize }
                    pub fn signed_to_unsigned(x: i8) -> u16 { x as u16 }
                    pub fn widen_signed(x: i8) -> i16 { x as i16 }
                    pub fn widen_unsigned_to_signed(x: u8) -> i16 { x as i16 }
                    pub fn change_sign_128(x: u128) -> i128 { x as i128 }
                    pub fn to_float(x: u64) -> f64 { x as f64 }
                ".into(),
            };
        }

        fn after_analysis<'tcx>(&mut self, _: &Compiler, tcx: TyCtxt<'tcx>) -> Compilation {
            for (name, unsigned_max, signed_range, expected) in [
                ("narrow", None, None, false),
                ("narrow", Some(255), None, true),
                ("narrow", Some(256), None, false),
                ("unsigned_to_signed", None, None, false),
                ("unsigned_to_signed", Some(isize::MAX as u64), None, true),
                ("signed_to_unsigned", None, None, false),
                ("signed_to_unsigned", Some(127), None, false),
                ("signed_to_unsigned", None, Some((0, i128::MAX)), true),
                ("widen_signed", None, None, true),
                ("widen_unsigned_to_signed", None, None, true),
                ("change_sign_128", None, None, false),
                ("to_float", None, None, false),
            ] {
                let def = tcx.hir_body_owners()
                    .find(|&def| tcx.item_name(def.to_def_id()).as_str() == name)
                    .expect("find cast test function");
                let body = tcx.optimized_mir(def.to_def_id());
                let (cast, src) = body.basic_blocks[START_BLOCK].statements.iter().find_map(|stmt| {
                    let StatementKind::Assign(assign) = &stmt.kind else { return None };
                    let Rvalue::Cast(_, operand, _) = &assign.1 else { return None };
                    if assign.0.local != RETURN_PLACE {
                        return None;
                    }
                    super::transfer::operand_local(operand).map(|src| (stmt, src))
                }).expect("find cast into return place");
                let mut state = BlockState::default();
                if let Some(upper) = unsigned_max {
                    state.const_upper.insert(src, upper);
                }
                if let Some(range) = signed_range {
                    state.signed_ranges.insert(src, range);
                }
                super::transfer::apply_statement(&mut state, tcx, body, cast);
                assert_eq!(state.locals_are_eq(RETURN_PLACE, src), expected,
                    "{name} with bounds {unsigned_max:?}, {signed_range:?}");
            }
            self.0 = true;
            Compilation::Stop
        }
    }

    let sysroot = std::process::Command::new("rustc")
        .arg("--print=sysroot")
        .output()
        .expect("query pinned rustc sysroot");
    assert!(sysroot.status.success());
    let sysroot = String::from_utf8(sysroot.stdout).expect("rustc sysroot is UTF-8");
    let args = [
        "rustc".to_owned(),
        format!("--sysroot={}", sysroot.trim()),
        "--crate-type=lib".to_owned(),
        "-Zmir-opt-level=0".to_owned(),
        "cast_equality.rs".to_owned(),
    ];
    let mut callbacks = CheckCasts(false);
    rustc_driver::compiler_entrypoint(&args, &mut callbacks);
    assert!(callbacks.0, "rustc did not run cast equality checks");
}

#[test]
fn deref_base_follows_one_reborrow() {
    let (v, r) = (l(1), l(2));
    let mut s = BlockState::default();
    assert_eq!(s.deref_base(r), r);
    s.ref_base.insert(r, v);
    assert_eq!(s.deref_base(r), v);
}

// ── overwritten and untracked locals ───────────────────────────────────────

/// `c = x < 10`, with `x` = `l(1)` and `c` = `l(2)`.
fn compared() -> BlockState {
    let mut s = BlockState::default();
    s.const_lt.insert(l(2), (l(1), 10));
    s.lt_facts.insert(l(2), l(1));
    s
}

#[test]
fn overwriting_an_operand_drops_what_was_concluded_from_it() {
    let (x, c) = (l(1), l(2));
    let mut s = compared();
    s.nonzero_if_true.insert(c, x);
    s.eq_pair_if_true.insert(l(3), (x, l(4)));
    s.cast_origin.insert(l(5), x);
    s.bounded.insert(x);
    s.array_components.insert(l(8), vec![x, l(9)]);
    s.index_bounded_for.insert((x, l(6)));
    s.index_bounded_for.insert((l(7), x)); // `x` as the collection stays
    s.forget_derived_from(x);
    assert!(s.const_lt.is_empty() && s.lt_facts.is_empty() && s.nonzero_if_true.is_empty());
    assert!(s.eq_pair_if_true.is_empty() && s.cast_origin.is_empty() && s.bounded.is_empty());
    assert_eq!(s.index_bounded_for.iter().collect::<Vec<_>>(), [&(l(7), x)]);
    assert!(s.array_components.is_empty() && s.stale_results.contains(&c));
}

#[test]
fn join_does_not_bring_back_a_stale_comparison() {
    let kept = compared();
    let mut overwritten = compared();
    overwritten.forget_derived_from(l(1));
    for (a, b) in [(&kept, &overwritten), (&overwritten, &kept)] {
        let (j, _) = a.join_with(b);
        assert!(j.const_lt.is_empty() && j.lt_facts.is_empty());
    }
    // A loop re-joins the same states until nothing changes.
    let (j, changed) = overwritten.join_with(&kept);
    assert!(!changed, "a description that is only dropped again is no change");
    assert_eq!(j, overwritten);
}

#[test]
fn join_drops_descriptions_of_an_untracked_local() {
    let mut untracked = BlockState::default();
    untracked.untracked.insert(l(2));
    let (j, _) = compared().join_with(&untracked);
    assert!(j.untracked.contains(&l(2)));
    assert!(j.const_lt.is_empty() && j.lt_facts.is_empty());
}

#[test]
fn initialization_invalidation_survives_borrow_target_joins() {
    let (first, second, other, borrow) = (l(1), l(2), l(3), l(4));
    let mut left = BlockState::default();
    for local in [first, second, other] {
        left.init.insert(local, InitState::Initialized);
        left.mu_field_inits.insert(local, [0].into());
    }
    left.collection_write_targets.insert(borrow, [first].into());
    let mut right = left.clone();
    right.collection_write_targets.insert(borrow, [second].into());

    let (before_write, _) = left.join_with(&right);
    let mut after_write = before_write.clone();
    after_write.forget_initialization_through(borrow);

    for state in [
        after_write.clone(),
        before_write.join_with(&after_write).0,
        after_write.join_with(&before_write).0,
    ] {
        for local in [first, second] {
            assert!(!state.local_is_maybeuninit_initialized(local));
            assert!(!state.mu_field_inits.contains_key(&local));
        }
        assert!(state.local_is_maybeuninit_initialized(other));
        assert!(state.mu_field_inits.contains_key(&other));
    }
}

#[test]
fn initialization_invalidation_at_mutable_calls() {
    use rustc_driver::{Callbacks, Compilation};
    use rustc_interface::interface::{Compiler, Config};
    use rustc_middle::mir::{START_BLOCK, TerminatorKind};
    use rustc_middle::ty::TyCtxt;
    use rustc_session::config::Input;
    use rustc_span::FileName;

    use super::transfer::{apply_statement, apply_terminator};

    struct CheckTransfer(bool);

    impl Callbacks for CheckTransfer {
        fn config(&mut self, config: &mut Config) {
            config.input = Input::Str {
                name: FileName::Custom("initialization_transfer.rs".into()),
                input: r"
                    use std::mem::MaybeUninit;
                    pub fn check() {
                        let other = MaybeUninit::new(0_u32);
                        let mut slot = MaybeUninit::new(1_u32);
                        inspect(&slot);
                        inspect_aggregate(Repeated(Slot(&slot), Slot(&slot)));
                        let _ = slot.as_mut_ptr();
                        replace(&mut slot);
                        slot.write(3);
                        inspect(&slot);
                        replace_aggregate((Slot(&other), Slot(&mut slot)));
                    }
                    struct Slot<T>(T);
                    struct Repeated<T>(Slot<T>, Slot<T>);
                    fn inspect(_: &MaybeUninit<u32>) {}
                    fn inspect_aggregate(value: Repeated<&MaybeUninit<u32>>) { let _ = value.1.0; }
                    fn replace(slot: &mut MaybeUninit<u32>) { *slot = MaybeUninit::new(2); }
                    fn replace_aggregate(value: (Slot<&MaybeUninit<u32>>, Slot<&mut MaybeUninit<u32>>)) {
                        *value.1.0 = MaybeUninit::new(4);
                    }
                ".into(),
            };
        }

        fn after_analysis<'tcx>(&mut self, _: &Compiler, tcx: TyCtxt<'tcx>) -> Compilation {
            let def = tcx.hir_body_owners()
                .find(|&def| tcx.item_name(def.to_def_id()).as_str() == "check")
                .expect("find transfer test function");
            let body = tcx.optimized_mir(def.to_def_id());
            let mut state = BlockState::default();
            let mut block = START_BLOCK;
            let mut slot = None;
            let mut observed = Vec::new();
            loop {
                let data = &body.basic_blocks[block];
                for statement in &data.statements {
                    apply_statement(&mut state, tcx, body, statement);
                }
                let terminator = &data.terminator;
                match &terminator.kind {
                    TerminatorKind::Call { destination, target: Some(next), .. } => {
                        if observed.len() == 1 {
                            slot = Some(destination.local);
                        }
                        apply_terminator(&mut state, tcx, body, block, terminator, &Default::default());
                        observed.push(slot.is_some_and(|slot| state.local_is_maybeuninit_initialized(slot)));
                        block = *next;
                    }
                    TerminatorKind::Goto { target, .. } => block = *target,
                    TerminatorKind::Return => break,
                    kind => panic!("unexpected terminator: {kind:?}"),
                }
            }
            // Constructors, shared reads, address derivation, mutable call,
            // write, shared read, mutable aggregate call.
            assert_eq!(observed, [false, true, true, true, true, false, true, true, false]);
            self.0 = true;
            Compilation::Stop
        }
    }

    let sysroot = std::process::Command::new("rustc")
        .arg("--print=sysroot")
        .output()
        .expect("query pinned rustc sysroot");
    assert!(sysroot.status.success());
    let sysroot = String::from_utf8(sysroot.stdout).expect("rustc sysroot is UTF-8");
    let args = [
        "rustc".to_owned(),
        format!("--sysroot={}", sysroot.trim()),
        "--crate-type=lib".to_owned(),
        "-Zmir-opt-level=0".to_owned(),
        "initialization_transfer.rs".to_owned(),
    ];
    let mut callbacks = CheckTransfer(false);
    rustc_driver::compiler_entrypoint(&args, &mut callbacks);
    assert!(callbacks.0, "rustc did not run initialization transfer checks");
}

#[test]
fn forgetting_a_value_keeps_facts_about_the_local_as_a_collection() {
    let (x, n) = (l(1), l(2));
    let mut s = BlockState::default();
    s.nonzero.insert(x);
    s.const_upper.insert(x, 5);
    s.const_lower.insert(x, 1);
    s.len_of.insert(x, l(3));
    s.len_of.insert(n, x);
    s.nonempty.insert(x);
    s.forget_value_facts(x);
    assert!(s.nonzero.is_empty() && s.const_upper.is_empty() && s.const_lower.is_empty());
    assert_eq!(s.len_of.get(&x), None);
    assert_eq!(s.len_of.get(&n), Some(&x));
    assert!(s.nonempty.contains(&x));
}
