use std::collections::{BTreeSet, HashMap, HashSet};

use rustc_hir::def_id::DefId;
use rustc_middle::mir::{BinOp, Local};

use crate::analysis::object::{HeapMap, HeapState, InitState, ObjectId};
use crate::analysis::typestate::{ProtocolId, ProtocolState, TypestateMap};

#[derive(Clone, Debug, Default, PartialEq)]
pub struct BlockState {
    pub(crate) collection_bounds: super::collection_bounds::CollectionBounds,
    pub heap: HeapMap,
    /// Each Local may point to a set of abstract objects (join = union).
    pub points_to: HashMap<Local, BTreeSet<ObjectId>>,
    /// A Local may hold multiple protocol instances at a merge point (join = union of sets).
    pub local_proto: HashMap<Local, BTreeSet<ProtocolId>>,
    pub typestate: TypestateMap,
    /// Set when `mem::forget` is called on a local that has no tracked ProtocolId —
    /// typically a guard received as a function parameter. Used by the lock-state
    /// checker to avoid false positives when force_unlock follows a parameter-guard forget.
    pub untracked_forget_seen: bool,
    /// Tracks whether each `MaybeUninit` local is provably initialized.
    /// Absence from the map means `Unknown`. Join is per-key: Initialized ⊓ Unknown = Unknown.
    /// Keys present in only one branch are inserted with `Unknown` conservatively — actually
    /// for keys only in `other`, we propagate them as-is (they weren't observed on `self`'s
    /// path, so we union in the new info with `changed = true`).
    pub init: HashMap<Local, InitState>,
    /// Locals that are known to have had bytes written to a `BufMut` region before any
    /// `advance_mut` call. Join is INTERSECTION: a local is only "written" if ALL predecessor
    /// paths wrote to it (so we only suppress `advance_mut` when we are certain).
    pub buf_written: HashSet<Local>,
    /// cmp_result_local → lhs_local: this comparison-result local holds (lhs < something).
    /// Used for bounds range tracking. Join is UNION.
    pub lt_facts: HashMap<Local, Local>,
    /// cmp_result_local → lhs_local: this comparison-result local holds (lhs >= something).
    /// Used for bounds range tracking. Join is UNION.
    pub ge_facts: HashMap<Local, Local>,
    /// cmp_result_local → lhs_local: this comparison-result local holds (lhs <= something).
    /// Used for bounds range tracking. Join is UNION.
    pub le_facts: HashMap<Local, Local>,
    /// cmp_result_local → lhs_local: this comparison-result local holds (lhs > something).
    /// Used for bounds range tracking. Join is UNION.
    pub gt_facts: HashMap<Local, Local>,
    /// Locals proven to be < some length (via Assert terminator). Join is INTERSECTION.
    pub bounded: HashSet<Local>,
    /// Locals proven to be <= some length (via Assert terminator). Join is INTERSECTION.
    pub bounded_or_eq: HashSet<Local>,
    /// pointer-local → set of *owner* locals whose interior allocation this
    /// pointer aliases. Established when a pointer is loaded from the interior of
    /// an owner (typically `&mut self`), directly or via a callee summarised as
    /// returning a pointer into a parameter. BROKEN by any write to the owner
    /// (the field may have been reassigned). Join is UNION (may-alias): if the
    /// pointer aliases an owner on *any* incoming path, freeing it there can
    /// leave that owner dangling. Used to detect double-free / UAF where the
    /// second free happens later through the owner (e.g. its `Drop`).
    pub owner_alias: HashMap<Local, BTreeSet<Local>>,
    /// fn-pointer local → the concrete fn it was reified from (`foo as fn(..)`).
    /// Lets an *indirect* call through such a pointer be resolved to a known
    /// target and its summary applied. Join keeps a mapping only if all paths
    /// agree on the target (must-resolve), so resolution stays conservative.
    pub fn_ptr_targets: HashMap<Local, DefId>,
    /// Parameter locals whose backing buffer was reallocated somewhere in this
    /// body (a realloc method called on a value aliasing the parameter). Used to
    /// derive a `reallocs_param` summary so wrapper methods like
    /// `BitVec::into_boxed_slice` propagate the realloc effect. Join is UNION.
    pub realloced_params: BTreeSet<Local>,
    /// Borrow temporary to base local, used to attribute a reborrow back to
    /// its collection. Join is INTERSECTION with agreement.
    pub ref_base: HashMap<Local, Local>,
    /// Possible roots of borrows. Union at joins so writes through a
    /// reference chosen on different paths invalidate every candidate.
    pub collection_write_targets: HashMap<Local, BTreeSet<Local>>,
    /// result-of-`len()`-call → collection local. Join is UNION.
    pub len_of: HashMap<Local, Local>,
    /// result-of-`capacity()`-call → collection local. Join is UNION.
    pub cap_of: HashMap<Local, Local>,
    /// comparison-result local → collection local, where the collection is proven
    /// to have spare capacity (`len < capacity`) when the comparison is TRUE
    /// (e.g. `Lt(len(C), cap(C))`). Drained on the taken `SwitchInt` edge. UNION.
    pub spare_if_true: HashMap<Local, Local>,
    /// Like `spare_if_true` but the collection has spare capacity when the
    /// comparison is FALSE (e.g. early-return `if len(C) >= cap(C) { return }`).
    pub spare_if_false: HashMap<Local, Local>,
    /// Collections proven to currently have spare capacity (`len < capacity`) on
    /// ALL paths reaching here. Set on the taken `SwitchInt` edge of a
    /// len/capacity guard; cleared when the collection is passed to any call (it
    /// may mutate the length). Join is INTERSECTION (like `bounded`).
    pub has_spare: HashSet<Local>,
    /// comparison-result local → collection local proven to be exactly full
    /// (`len == capacity`) when the comparison is TRUE (e.g. `Eq(len(C), cap(C))`).
    /// Drained on the taken `SwitchInt` edge. UNION.
    pub full_if_true: HashMap<Local, Local>,
    /// Like `full_if_true` but the collection is full when the comparison is
    /// FALSE (e.g. early-return `if len(C) != cap(C) { return }`).
    pub full_if_false: HashMap<Local, Local>,
    /// Collections proven to be exactly full (`len == capacity`) on ALL paths.
    /// Mirror of `has_spare` for the `into_inner_unchecked`-style APIs whose
    /// safety condition is "completely full". Join is INTERSECTION.
    pub is_full: HashSet<Local>,

    /// `is_empty()` result → collection local: the collection is non-empty when
    /// the result is FALSE (`if !v.is_empty() { .. }`). Drained on the false
    /// `SwitchInt` edge. Join = UNION.
    pub nonempty_if_false: HashMap<Local, Local>,
    /// Collections proven non-empty (`len ≥ 1`) on ALL reaching paths. Cleared,
    /// like `has_spare`, when the collection is passed mutably to any call.
    /// Join = INTERSECTION.
    pub nonempty: HashSet<Local>,

    // ── value-range / scalar-property domain ───────────────────────────────
    // These fields power suppression for NonZero, NotNan, char-from-u32 etc.

    /// Locals proven ≠ 0 on ALL reaching paths (e.g. `if n != 0`). Join =
    /// INTERSECTION.  Derived from `nonzero_if_true/false` at `SwitchInt` edges,
    /// and from `const_lower ≥ 1`.
    pub nonzero: HashSet<Local>,
    /// cmp-result → local: cmp = `local != 0` (or `local > 0` etc.).
    /// True edge of the SwitchInt → nonzero. Join = UNION.
    pub nonzero_if_true: HashMap<Local, Local>,
    /// cmp-result → local: cmp = `local == 0`.
    /// False edge of the SwitchInt → nonzero. Join = UNION.
    pub nonzero_if_false: HashMap<Local, Local>,

    /// Locals proven not-NaN (is_finite) on ALL reaching paths. Join = INTERSECTION.
    pub finite: HashSet<Local>,
    /// cmp-result → float-local: cmp = `is_finite(local)`.
    /// True edge → finite. Join = UNION.
    pub finite_if_true: HashMap<Local, Local>,
    /// cmp-result → float-local: cmp = `is_nan(local)`.
    /// False edge → finite. Join = UNION.
    pub nan_if_true: HashMap<Local, Local>,

    /// Proven constant upper bound: `local ≤ bound`. Join = INTERSECTION of
    /// keys, MAX of values (weaker bound holds on all paths).
    pub const_upper: HashMap<Local, u64>,
    /// Proven constant lower bound: `local ≥ bound`. Join = INTERSECTION of
    /// keys, MIN of values (weaker bound holds on all paths).
    pub const_lower: HashMap<Local, u64>,
    /// cmp-result → (local, k): cmp = `local < k`. Drain into `const_upper`
    /// on the true SwitchInt edge. Join = UNION.
    pub const_lt: HashMap<Local, (Local, u64)>,
    /// cmp-result → (local, k): cmp = `local ≤ k`. Join = UNION.
    pub const_le: HashMap<Local, (Local, u64)>,
    /// cmp-result → (local, k): cmp = `local > k`. Drain into `const_lower`
    /// on the true SwitchInt edge. Join = UNION.
    pub const_gt: HashMap<Local, (Local, u64)>,
    /// cmp-result → (local, k): cmp = `local ≥ k`. Join = UNION.
    pub const_ge: HashMap<Local, (Local, u64)>,
    /// Signed bounds for cast contracts, kept separate from unsigned facts.
    pub signed_ranges: HashMap<Local, (i128, i128)>,
    /// Comparison result → (signed local, comparison, signed constant).
    pub signed_comparisons: HashMap<Local, (Local, BinOp, i128)>,
    /// Signed operands or boolean comparison results that may change through an alias.
    pub signed_address_taken: HashSet<Local>,
    /// Locals that may be written without a direct assignment: mutably
    /// borrowed, address taken, or an `asm!` output. No value facts are kept
    /// or recorded for them. Join = UNION.
    pub untracked: HashSet<Local>,
    /// Comparison and cast results whose operand has been overwritten since
    /// they were computed. Join = UNION, and it overrides the union joins of
    /// the maps that describe them.
    pub stale_results: HashSet<Local>,

    // ── local-pair equality / disequality domain ───────────────────────────
    /// Canonical pairs (a.index() ≤ b.index()) proven equal on ALL reaching
    /// paths — from `Eq(a, b)` true edge or `Ne(a, b)` false edge.
    /// Drives suppression of stride-coherence checks (matrixmultiply, etc.).
    /// Join = INTERSECTION. Cleared when either local is reassigned.
    pub eq_locals: HashSet<(Local, Local)>,
    /// `dst = integer_cast(src)` → `cast_origin[dst] = src`. Lets
    /// `locals_are_eq` see through `k as isize` style conversions so that an
    /// `isize` stride argument is recognised as equal to its `usize` source.
    /// Join = UNION. Cleared when dst is reassigned.
    pub cast_origin: HashMap<Local, Local>,

    // ── local-pair disequality domain ──────────────────────────────────────
    /// `cmp_local → (a, b)`: `cmp = Ne(a, b)` where both are plain locals.
    /// True SwitchInt edge drains into `keys_are_ne`. Join = UNION.
    pub ne_pair_if_true: HashMap<Local, (Local, Local)>,
    /// `cmp_local → (a, b)`: `cmp = Eq(a, b)` where both are plain locals.
    /// False SwitchInt edge drains into `keys_are_ne`. Join = UNION.
    pub eq_pair_if_true: HashMap<Local, (Local, Local)>,
    /// Canonical pairs (a.index() ≤ b.index()) of locals proven ≠ on ALL
    /// reaching paths — from explicit `if a != b` or `if a == b { return }`.
    /// Drives suppression of `Slab::get2_unchecked_mut` when the two keys are
    /// provably disjoint. Join = INTERSECTION. Cleared when either local is
    /// reassigned.
    pub keys_are_ne: HashSet<(Local, Local)>,

    // ── multi-dimensional index domain ─────────────────────────────────────
    /// Maps an array/tuple aggregate local to the ordered list of component
    /// locals it was built from: `_idx = [i, j]` → `array_components[_idx] = [i, j]`.
    /// Only populated when ALL operands are plain (projection-free) locals.
    /// Used to decompose ndarray and simd indices into scalar components that
    /// can each be checked against `bounded`. Join = UNION.
    pub array_components: HashMap<Local, Vec<Local>>,

    // ── collection-specific index bounds domain ────────────────────────────
    // These connect an index to the specific collection it was compared against,
    // enabling more precise suppression than the generic `bounded` domain which
    // only records that *some* comparison was performed.
    /// cmp_local → (idx_local, coll_local): this bool is `true` iff `idx < coll.len()`.
    /// The collection-specific analog of `lt_facts`. Join = INTERSECTION.
    pub lt_for: HashMap<Local, (Local, Local)>,
    /// cmp_local → (idx_local, coll_local): this bool is `true` iff `idx <= coll.len()`.
    /// Join = INTERSECTION.
    pub le_for: HashMap<Local, (Local, Local)>,
    /// (idx, coll) pairs where idx is proven `< coll.len()` on ALL reaching paths.
    /// Tighter than `bounded`: also identifies which collection the bound applies to,
    /// enabling detection of `if i < a.len() { b.get_unchecked(i) }` mismatches.
    /// Join = INTERSECTION.
    pub index_bounded_for: HashSet<(Local, Local)>,
    /// (idx, coll) pairs where idx is proven `<= coll.len()` on ALL reaching paths.
    /// Used for `split_at_unchecked` which requires `mid <= len`.
    /// Join = INTERSECTION.
    pub index_bounded_or_eq_for: HashSet<(Local, Local)>,

    // ── fd-lifecycle / I/O-safety domain ───────────────────────────────────
    /// Locals whose integer value was produced by `into_raw_fd/socket/handle`.
    /// Suppresses `from_raw_fd` for the canonical transfer pattern (safe).
    /// Join = INTERSECTION (only suppress if provable on ALL paths).
    pub fd_origin: HashSet<Local>,
    /// Locals whose raw-fd integer was already passed to `from_raw_fd/socket/
    /// handle`. A second `from_raw_*` on the same local is double-ownership.
    /// Join = UNION (escalate if consumed on ANY path).
    pub fd_consumed: HashSet<Local>,
    /// Set on any path that calls `thread::spawn` or `thread::Builder::spawn`.
    /// Used to escalate `env::set_var` when provably concurrent. Join = OR.
    pub thread_spawned: bool,

    // ── cast-away-const aliasing domain ────────────────────────────────────
    /// Locals whose `*mut T` value was obtained by casting a `*const T` (or
    /// `*const T`-derived) pointer via `PtrToPtr`/Transmute. Writing through
    /// such a pointer is UB if the original pointee was not behind `UnsafeCell`.
    /// This is the dominant "shared mutation" CVE pattern: `Arc::as_ptr() as *mut T`.
    /// Join = UNION (may-have-const-origin on any path → flag on all paths).
    pub const_ptr_cast: HashSet<Local>,

    // ── allocation-size overflow domain ────────────────────────────────────
    /// Locals whose value was produced by arithmetic (Mul or Add) where the
    /// result could exceed `isize::MAX` — the maximum valid allocation size per
    /// Rust's memory model. Set when either operand lacks a proven upper bound,
    /// or when proven bounds show the product/sum can exceed isize::MAX.
    /// Cleared when the destination has proven-safe bounds (both operands known
    /// and their product/sum ≤ isize::MAX). Fires `alloc_size_overflow` at
    /// `Layout::from_size_align_unchecked(size, …)` when size is flagged here.
    /// Join = UNION (potential overflow on any path → flag all paths).
    pub mul_overflow: HashSet<Local>,

    // ── layout-overflow tracking domain ────────────────────────────────────
    /// Locals holding a `Layout` value that was produced by
    /// `Layout::from_size_align_unchecked(size, _)` where `size ∈ mul_overflow`.
    /// When this layout is passed to `alloc()`/`alloc_zeroed()`/`realloc()`,
    /// the allocator receives a potentially too-small size (overflow wrap).
    /// Propagated through moves/copies of the layout local.
    /// Join = UNION.
    pub layout_overflow: HashSet<Local>,

    // ── struct-field ownership domain ──────────────────────────────────────
    /// (base_local, field_idx) → set of raw-owned objects stored into that field.
    /// Populated when `(*base).field_N = move tracked_ptr` and the source has
    /// `RawOwned` (or any tracked) objects — instead of escaping them, we keep
    /// them here so that `dst = (*base).field_N` can restore tracking.
    /// Key: base local (the struct or `&mut Struct` reference) + field index (u32).
    /// Join = UNION: if the field held a tracked pointer on ANY path, we may see it.
    pub field_owned: HashMap<(Local, u32), BTreeSet<ObjectId>>,

    // ── MaybeUninit sub-field initialization domain ────────────────────────
    /// ptr_local → mu_local: raw `*mut T` pointer obtained from
    /// `MaybeUninit::<T>::as_mut_ptr()`. Used to connect projected field
    /// writes `(*ptr).field_i = val` back to the originating MaybeUninit
    /// local so that field-wise initialization can be tracked.
    /// Join = INTERSECTION with agreement: keep only if ALL paths agree on
    /// which MaybeUninit local a given pointer came from.
    pub mu_raw_ptr: HashMap<Local, Local>,

    /// mu_local → set of field indices (of the inner type T) that have been
    /// written via `(*mu_raw_ptr[ptr]).field_i = val`. When the set covers
    /// ALL fields of T (for struct types), `init[mu_local]` is upgraded to
    /// `Initialized`, suppressing `assume_init` findings.
    /// Join = INTERSECTION of field sets: a field counts only if written on
    /// ALL incoming paths.
    pub mu_field_inits: HashMap<Local, HashSet<u32>>,

    // ── union variant tracking domain ──────────────────────────────────────
    /// union-local (or ptr-to-union-local) → field index most recently written.
    /// Only set for user-defined unions (stdlib unions like `MaybeUninit` are excluded).
    /// Absence means the active field is unknown (field was never written, or the union
    /// came from an opaque source, or two predecessor paths disagree).
    /// Join = INTERSECTION with agreement: keep the entry only when ALL predecessor
    /// paths wrote the SAME field index. Divergence → entry removed (unknown).
    /// Cleared when the local is wholly reassigned (non-projected write).
    pub active_variant: HashMap<Local, u32>,
}

impl BlockState {
    /// Merge `other` into `self`. Returns `(merged, changed)`.
    pub fn join_with(&self, other: &Self) -> (Self, bool) {
        let mut result = self.clone();
        let mut changed = result.collection_bounds.intersect(&other.collection_bounds);

        for (id, state) in &other.heap {
            let entry = result.heap.entry(*id).or_insert_with(|| {
                changed = true;
                state.clone()
            });
            let joined = entry.join(state);
            if joined != *entry {
                changed = true;
                *entry = joined;
            }
        }

        for (local, objs) in &other.points_to {
            let entry = result.points_to.entry(*local).or_default();
            let before = entry.len();
            for id in objs.iter().copied() {
                entry.insert(id);
            }
            if entry.len() != before {
                changed = true;
            }
        }

        // Union protocol sets — different branches may bind different guards to the same local.
        for (local, other_protos) in &other.local_proto {
            let entry = result.local_proto.entry(*local).or_default();
            let before = entry.len();
            for &pid in other_protos {
                entry.insert(pid);
            }
            if entry.len() != before {
                changed = true;
            }
        }

        for (id, state) in &other.typestate {
            let entry = result.typestate.entry(*id).or_insert_with(|| {
                changed = true;
                state.clone()
            });
            let joined = entry.join(state);
            if joined != *entry {
                changed = true;
                *entry = joined;
            }
        }

        if other.untracked_forget_seen && !result.untracked_forget_seen {
            result.untracked_forget_seen = true;
            changed = true;
        }

        // Join init maps: for keys in both, join the values; for keys only in other,
        // insert them (we gained new information about a branch's init state).
        for (local, other_init) in &other.init {
            match result.init.get(local).cloned() {
                None => {
                    // Key was absent on self's path; propagate other's value.
                    result.init.insert(*local, other_init.clone());
                    changed = true;
                }
                Some(self_init) => {
                    let joined = self_init.join(other_init);
                    if joined != self_init {
                        changed = true;
                        result.init.insert(*local, joined);
                    }
                }
            }
        }

        // Join buf_written: INTERSECTION — only keep locals written on ALL paths.
        // If self has locals that other does NOT have, they must be removed (not all paths wrote).
        let new_buf_written: HashSet<Local> = result
            .buf_written
            .iter()
            .copied()
            .filter(|l| other.buf_written.contains(l))
            .collect();
        if new_buf_written != result.buf_written {
            changed = true;
            result.buf_written = new_buf_written;
        }
        // Locals only in other are not added (intersection excludes them).

        // Join lt_facts: UNION — propagate any comparison facts from either branch.
        for (local, lhs) in &other.lt_facts {
            result.lt_facts.entry(*local).or_insert_with(|| {
                changed = true;
                *lhs
            });
        }

        // Join ge_facts: UNION — same pattern as lt_facts.
        for (local, lhs) in &other.ge_facts {
            result.ge_facts.entry(*local).or_insert_with(|| {
                changed = true;
                *lhs
            });
        }

        // Join le_facts: UNION.
        for (local, lhs) in &other.le_facts {
            result.le_facts.entry(*local).or_insert_with(|| {
                changed = true;
                *lhs
            });
        }

        // Join gt_facts: UNION.
        for (local, lhs) in &other.gt_facts {
            result.gt_facts.entry(*local).or_insert_with(|| {
                changed = true;
                *lhs
            });
        }

        // Join bounded: INTERSECTION — a local is only proven bounded on ALL paths.
        let new_bounded: HashSet<Local> = result
            .bounded
            .iter()
            .copied()
            .filter(|l| other.bounded.contains(l))
            .collect();
        if new_bounded != result.bounded {
            changed = true;
            result.bounded = new_bounded;
        }

        // Join bounded_or_eq: INTERSECTION.
        let new_bounded_or_eq: HashSet<Local> = result
            .bounded_or_eq
            .iter()
            .copied()
            .filter(|l| other.bounded_or_eq.contains(l))
            .collect();
        if new_bounded_or_eq != result.bounded_or_eq {
            changed = true;
            result.bounded_or_eq = new_bounded_or_eq;
        }

        // Join owner_alias: UNION (may-alias) — a free is unsafe if the pointer
        // aliases a live owner on ANY path reaching it.
        for (local, owners) in &other.owner_alias {
            let entry = result.owner_alias.entry(*local).or_default();
            let before = entry.len();
            for &o in owners {
                entry.insert(o);
            }
            if entry.len() != before {
                changed = true;
            }
        }

        // Join fn_ptr_targets: keep a mapping only if both paths agree on the
        // target (must-resolve); drop on conflict or absence.
        let merged: HashMap<Local, DefId> = result
            .fn_ptr_targets
            .iter()
            .filter(|(l, did)| other.fn_ptr_targets.get(l) == Some(did))
            .map(|(l, did)| (*l, *did))
            .collect();
        if merged != result.fn_ptr_targets {
            changed = true;
            result.fn_ptr_targets = merged;
        }

        // Join realloced_params: UNION.
        for &p in &other.realloced_params {
            if result.realloced_params.insert(p) {
                changed = true;
            }
        }

        for (&local, targets) in &other.collection_write_targets {
            let joined = result.collection_write_targets.entry(local).or_default();
            let before = joined.len();
            joined.extend(targets);
            changed |= before != joined.len();
        }

        // Join the attribution maps (borrow -> collection, len()/capacity()
        // result -> collection, condition -> collection): keep a key only when
        // both paths map it to the SAME collection. A union would let one
        // path's attribution describe a value that, on the other path, came
        // from a different collection (or none), e.g. `n` = `v.len()` on one
        // arm and `w.len()` or a constant on the other.
        for (map_self, map_other) in [
            (&mut result.ref_base, &other.ref_base),
            (&mut result.len_of, &other.len_of),
            (&mut result.cap_of, &other.cap_of),
            (&mut result.spare_if_true, &other.spare_if_true),
            (&mut result.spare_if_false, &other.spare_if_false),
            (&mut result.full_if_true, &other.full_if_true),
            (&mut result.full_if_false, &other.full_if_false),
            (&mut result.nonempty_if_false, &other.nonempty_if_false),
        ] {
            let before = map_self.len();
            map_self.retain(|local, base| map_other.get(local) == Some(base));
            if map_self.len() != before {
                changed = true;
            }
        }

        // Join has_spare / is_full / nonzero / finite: INTERSECTION.
        for (set_self, set_other) in [
            (&mut result.has_spare, &other.has_spare),
            (&mut result.is_full, &other.is_full),
            (&mut result.nonempty, &other.nonempty),
            (&mut result.nonzero, &other.nonzero),
            (&mut result.finite, &other.finite),
        ] {
            let new_set: HashSet<Local> =
                set_self.iter().copied().filter(|l| set_other.contains(l)).collect();
            if new_set != *set_self {
                changed = true;
                *set_self = new_set;
            }
        }

        // Join value-range aux maps: UNION (same as lt_facts).
        for (map_self, map_other) in [
            (&mut result.nonzero_if_true, &other.nonzero_if_true),
            (&mut result.nonzero_if_false, &other.nonzero_if_false),
            (&mut result.finite_if_true, &other.finite_if_true),
            (&mut result.nan_if_true, &other.nan_if_true),
        ] {
            for (local, base) in map_other {
                map_self.entry(*local).or_insert_with(|| {
                    changed = true;
                    *base
                });
            }
        }
        for (map_self, map_other) in [
            (&mut result.const_lt, &other.const_lt),
            (&mut result.const_le, &other.const_le),
            (&mut result.const_gt, &other.const_gt),
            (&mut result.const_ge, &other.const_ge),
        ] {
            for (local, pair) in map_other {
                map_self.entry(*local).or_insert_with(|| {
                    changed = true;
                    *pair
                });
            }
        }

        // Join const_upper: INTERSECTION of keys, MAX of values (weakest bound
        // that holds on ALL paths).
        let new_upper: HashMap<Local, u64> = result
            .const_upper
            .iter()
            .filter_map(|(l, &a)| {
                let b = other.const_upper.get(l)?;
                Some((*l, a.max(*b)))
            })
            .collect();
        if new_upper != result.const_upper {
            changed = true;
            result.const_upper = new_upper;
        }

        // Join const_lower: INTERSECTION of keys, MIN of values.
        let new_lower: HashMap<Local, u64> = result
            .const_lower
            .iter()
            .filter_map(|(l, &a)| {
                let b = other.const_lower.get(l)?;
                Some((*l, a.min(*b)))
            })
            .collect();
        if new_lower != result.const_lower {
            changed = true;
            result.const_lower = new_lower;
        }

        result.signed_ranges.retain(|l, (lo, hi)| {
            let Some(&(other_lo, other_hi)) = other.signed_ranges.get(l) else {
                changed = true;
                return false;
            };
            let joined = ((*lo).min(other_lo), (*hi).max(other_hi));
            changed |= joined != (*lo, *hi);
            (*lo, *hi) = joined;
            true
        });
        result.signed_comparisons.retain(|l, comparison| {
            let keep = other.signed_comparisons.get(l) == Some(comparison);
            changed |= !keep;
            keep
        });
        for &local in &other.signed_address_taken {
            changed |= result.signed_address_taken.insert(local);
        }
        for &local in &other.untracked {
            changed |= result.untracked.insert(local);
        }
        for &local in &other.stale_results {
            changed |= result.stale_results.insert(local);
        }

        // eq_locals: INTERSECTION — only suppress if equality proven on ALL paths.
        let new_eq: HashSet<(Local, Local)> = result
            .eq_locals.iter().copied().filter(|p| other.eq_locals.contains(p)).collect();
        if new_eq != result.eq_locals { changed = true; result.eq_locals = new_eq; }

        // cast_origin: UNION — keep provenance from either branch.
        for (local, src) in &other.cast_origin {
            result.cast_origin.entry(*local).or_insert_with(|| { changed = true; *src });
        }

        // ne_pair_if_true / eq_pair_if_true: UNION.
        for (local, pair) in &other.ne_pair_if_true {
            result.ne_pair_if_true.entry(*local).or_insert_with(|| { changed = true; *pair });
        }
        for (local, pair) in &other.eq_pair_if_true {
            result.eq_pair_if_true.entry(*local).or_insert_with(|| { changed = true; *pair });
        }

        // keys_are_ne: INTERSECTION — only suppress if ≠ is proven on ALL paths.
        let new_ne: HashSet<(Local, Local)> = result
            .keys_are_ne.iter().copied().filter(|p| other.keys_are_ne.contains(p)).collect();
        if new_ne != result.keys_are_ne {
            changed = true;
            result.keys_are_ne = new_ne;
        }

        // array_components: UNION — keep decomposition info from either branch.
        for (local, comps) in &other.array_components {
            result.array_components.entry(*local).or_insert_with(|| {
                changed = true;
                comps.clone()
            });
        }

        // fd_origin: INTERSECTION — only suppress transfer pattern if proven on ALL paths.
        let new_fd_origin: HashSet<Local> = result
            .fd_origin.iter().copied().filter(|l| other.fd_origin.contains(l)).collect();
        if new_fd_origin != result.fd_origin {
            changed = true;
            result.fd_origin = new_fd_origin;
        }

        // fd_consumed: UNION — escalate double-ownership if consumed on ANY path.
        for &l in &other.fd_consumed {
            if result.fd_consumed.insert(l) {
                changed = true;
            }
        }

        // thread_spawned: OR — once a thread was spawned on any path, it's concurrent.
        if other.thread_spawned && !result.thread_spawned {
            result.thread_spawned = true;
            changed = true;
        }

        // const_ptr_cast: UNION — flag mutation if const-origin is possible on any path.
        for &l in &other.const_ptr_cast {
            if result.const_ptr_cast.insert(l) {
                changed = true;
            }
        }

        // mul_overflow: UNION — flag overflow if possible on any path.
        for &l in &other.mul_overflow {
            if result.mul_overflow.insert(l) {
                changed = true;
            }
        }

        // layout_overflow: UNION.
        for &l in &other.layout_overflow {
            if result.layout_overflow.insert(l) {
                changed = true;
            }
        }

        // field_owned: UNION — if a field held a tracked pointer on any path, keep it.
        for (key, objs) in &other.field_owned {
            let entry = result.field_owned.entry(*key).or_default();
            let before = entry.len();
            for &id in objs {
                entry.insert(id);
            }
            if entry.len() != before {
                changed = true;
            }
        }

        // mu_raw_ptr: INTERSECTION with agreement — drop pointer if paths disagree on target.
        let new_mrp: HashMap<Local, Local> = result.mu_raw_ptr
            .iter()
            .filter_map(|(&l, &t)| {
                if other.mu_raw_ptr.get(&l) == Some(&t) { Some((l, t)) } else { None }
            })
            .collect();
        if new_mrp != result.mu_raw_ptr {
            changed = true;
            result.mu_raw_ptr = new_mrp;
        }

        // mu_field_inits: INTERSECTION of field sets — a field counts only if written on ALL paths.
        let new_mfi: HashMap<Local, HashSet<u32>> = result.mu_field_inits
            .iter()
            .filter_map(|(&l, fields)| {
                other.mu_field_inits.get(&l).map(|other_fields| {
                    let intersected: HashSet<u32> =
                        fields.iter().copied().filter(|f| other_fields.contains(f)).collect();
                    (l, intersected)
                })
            })
            .collect();
        if new_mfi != result.mu_field_inits {
            changed = true;
            result.mu_field_inits = new_mfi;
        }

        // active_variant: INTERSECTION with agreement.
        // Keep an entry only if all predecessor paths agree on which field is active.
        let new_av: HashMap<Local, u32> = result.active_variant
            .iter()
            .filter_map(|(&l, &idx)| {
                if other.active_variant.get(&l) == Some(&idx) { Some((l, idx)) } else { None }
            })
            .collect();
        if new_av != result.active_variant {
            changed = true;
            result.active_variant = new_av;
        }

        // A pending comparison can lose its collection attribution on any
        // incoming path, even while its boolean value remains live.
        for (map, other_map) in [(&mut result.lt_for, &other.lt_for), (&mut result.le_for, &other.le_for)] {
            let before = map.len();
            map.retain(|local, pair| other_map.get(local) == Some(pair));
            changed |= before != map.len();
        }

        // index_bounded_for / index_bounded_or_eq_for: INTERSECTION.
        // Only keep (idx, coll) pairs that are proven on ALL incoming paths.
        let new: HashSet<(Local, Local)> = result.index_bounded_for
            .iter().copied()
            .filter(|p| other.index_bounded_for.contains(p))
            .collect();
        if new != result.index_bounded_for { changed = true; result.index_bounded_for = new; }
        let new: HashSet<(Local, Local)> = result.index_bounded_or_eq_for
            .iter().copied()
            .filter(|p| other.index_bounded_or_eq_for.contains(p))
            .collect();
        if new != result.index_bounded_or_eq_for {
            changed = true;
            result.index_bounded_or_eq_for = new;
        }

        // The union joins above can bring back a description that the other
        // path dropped. Re-adding one only to drop it is no change; counting
        // it would keep a loop in the worklist for ever.
        for local in result.stale_results.union(&result.untracked).copied().collect::<Vec<_>>() {
            result.forget_description(local);
        }
        let changed = changed && result != *self;

        (result, changed)
    }

    /// Record that `ptr` aliases the interior of owner `owner`.
    pub fn set_owner_alias(&mut self, ptr: Local, owner: Local) {
        self.owner_alias.entry(ptr).or_default().insert(owner);
    }

    /// Propagate any owner-alias from `src` onto `dst` (used for copy/move/cast/
    /// aggregate-field rvalues). Clears `dst`'s entry if `src` has none.
    pub fn copy_owner_alias(&mut self, dst: Local, src: Local) {
        match self.owner_alias.get(&src).cloned() {
            Some(owners) => {
                self.owner_alias.insert(dst, owners);
            }
            None => {
                self.owner_alias.remove(&dst);
            }
        }
    }

    /// A write to (any projection rooted at) `owner` may reassign the field the
    /// alias referred to, so every alias to `owner` is conservatively broken.
    pub fn invalidate_owner(&mut self, owner: Local) {
        for owners in self.owner_alias.values_mut() {
            owners.remove(&owner);
        }
        self.owner_alias.retain(|_, owners| !owners.is_empty());
    }

    /// The owner locals (if any) whose interior `ptr` currently aliases.
    pub fn owners_of(&self, ptr: Local) -> impl Iterator<Item = Local> + '_ {
        self.owner_alias
            .get(&ptr)
            .into_iter()
            .flat_map(|s| s.iter().copied())
    }

    /// Remove all `field_owned` entries whose base local is `base`.
    /// Called when `base` is reassigned (no longer names the same struct).
    pub fn clear_field_owned_for(&mut self, base: Local) {
        self.field_owned.retain(|(l, _), _| *l != base);
    }

    /// Mark all objects reachable from `local` as Escaped and remove tracking.
    pub fn escape_local(&mut self, local: Local) {
        if let Some(objs) = self.points_to.remove(&local) {
            for id in objs {
                // Do not downgrade a freed/reconstituted state to Escaped.
                // An opaque call that receives a stale (MaybeFreed) pointer does
                // not make the stale-ness disappear — other locals that alias the
                // same object should still see it as freed.
                let current = self.heap.get(&id).copied();
                if !matches!(current, Some(HeapState::Reconstituted) | Some(HeapState::MaybeFreed)) {
                    self.heap.insert(id, HeapState::Escaped);
                }
            }
        }
        self.local_proto.remove(&local);
        self.owner_alias.remove(&local);
    }

    pub fn objects_for(&self, local: Local) -> impl Iterator<Item = ObjectId> + '_ {
        self.points_to
            .get(&local)
            .into_iter()
            .flat_map(|s| s.iter().copied())
    }

    /// Returns `true` if any protocol in scope was explicitly forgotten (`mem::forget`),
    /// including guards that arrived as function parameters (tracked via `untracked_forget_seen`).
    pub fn has_forgotten_protocol(&self) -> bool {
        self.untracked_forget_seen
            || self.typestate.values().any(|s| matches!(s, ProtocolState::Forgotten))
    }

    pub fn has_hazard_protocol(&self) -> bool {
        self.typestate.values().any(|s| s.is_hazard())
    }

    /// Returns `true` if every tracked object reachable from `local` is in the
    /// `RawOwned` state — i.e. the pointer came from a live `into_raw` call and
    /// the backing allocation has not been reconstituted or freed yet.
    /// Returns `false` if no objects are tracked (pointer is untracked / escaped).
    pub fn ptr_is_raw_owned(&self, local: Local) -> bool {
        let objs: Vec<_> = self.objects_for(local).collect();
        !objs.is_empty()
            && objs
                .iter()
                .all(|id| matches!(self.heap.get(id), Some(HeapState::RawOwned)))
    }

    /// Returns `true` if `local` was proven to be strictly less than some tracked
    /// length by an `Assert` terminator over a `Lt`/`Ge` comparison.
    pub fn local_is_bounded(&self, local: Local) -> bool {
        self.bounded.contains(&local)
    }

    /// Returns `true` if `local` was proven to be ≤ some value by an `Assert`
    /// terminator over a `Le`/`Gt` comparison. Also returns `true` when
    /// `local_is_bounded` is true (< implies <=).
    pub fn local_is_bounded_or_eq(&self, local: Local) -> bool {
        self.bounded.contains(&local) || self.bounded_or_eq.contains(&local)
    }

    /// Returns `true` if the collection in `local` was proven to currently have
    /// spare capacity (`len < capacity`) on all reaching paths — e.g. guarded by
    /// `if v.len() < v.capacity() { v.push_unchecked(x) }`. Used to suppress the
    /// capacity-checked-unchecked checkers (`push_unchecked`, …).
    pub fn collection_has_spare(&self, local: Local) -> bool {
        self.has_spare.contains(&local)
    }

    /// Returns `true` if `local` is proven ≠ 0 on all reaching paths — either
    /// by an explicit `!= 0` guard or because its proven lower bound is ≥ 1.
    pub fn local_is_nonzero(&self, local: Local) -> bool {
        self.nonzero.contains(&local)
            || self.const_lower.get(&local).map_or(false, |&lb| lb >= 1)
    }

    /// Returns `true` if `local` (a float) is proven not-NaN on all reaching
    /// paths — e.g. guarded by `if !f.is_nan()` or `if f.is_finite()`.
    pub fn local_is_finite(&self, local: Local) -> bool {
        self.finite.contains(&local)
    }

    /// Returns `true` if `local` (a `u32`) is proven to be a valid Unicode
    /// scalar value on all reaching paths: in range 0x0000..=0xD7FF or
    /// 0xE000..=0x10FFFF (the two disjoint halves of the valid scalar space
    /// that exclude the surrogate range 0xD800..=0xDFFF).
    pub fn local_is_valid_scalar(&self, local: Local) -> bool {
        let upper = self.const_upper.get(&local).copied();
        let lower = self.const_lower.get(&local).copied();
        // Must be within the Unicode range.
        let in_range = upper.map_or(false, |u| u <= 0x10FFFF);
        if !in_range {
            return false;
        }
        // Must not overlap the surrogate range [0xD800, 0xDFFF].
        let below_surrogates = upper.map_or(false, |u| u < 0xD800);  // ≤ 0xD7FF
        let above_surrogates = lower.map_or(false, |l| l > 0xDFFF);  // ≥ 0xE000
        below_surrogates || above_surrogates
    }

    /// Returns `true` if `local` is proven to be valid ASCII on all reaching paths
    /// (value ≤ 127). Suppresses `as_ascii_unchecked` calls where the argument
    /// was produced by e.g. `x & 0x7F`, a literal ≤ 127, or a u7-range value.
    pub fn local_is_ascii(&self, local: Local) -> bool {
        self.const_upper.get(&local).map_or(false, |&ub| ub <= 127)
    }

    /// Returns `true` if `idx` is proven `< coll.len()` (or `<= coll.len()` for
    /// `index_bounded_or_eq`) on all reaching paths. More precise than `bounded`:
    /// connects the index to the specific collection it was compared against.
    /// This catches `if i < a.len() { b.get_unchecked(i) }` as unsafe even
    /// though `bounded[i]` would suppress it.
    pub fn index_is_bounded_for(&self, idx: Local, coll: Local) -> bool {
        self.index_bounded_for.contains(&(idx, coll))
    }

    /// Returns `true` if `idx` is proven `<= coll.len()` on all reaching paths.
    /// Used for `split_at_unchecked` which requires `mid <= len`.
    pub fn index_is_bounded_or_eq_for(&self, idx: Local, coll: Local) -> bool {
        self.index_bounded_or_eq_for.contains(&(idx, coll))
    }

    /// Widening for the numeric bound domains, applied by the fixpoint once a
    /// block's entry state has kept changing: every `const_upper` /
    /// `const_lower` entry that differs from `prev` (the block's previous entry
    /// state) is dropped, i.e. becomes unknown. Without this a loop counter's
    /// bound creeps up by one per iteration (`i += 1` under `i ≤ k`) and the
    /// fixpoint never terminates. The keys of both maps only shrink under join
    /// (intersection), so once dropped a bound cannot come back and the
    /// iteration terminates. Signed ranges use the same widening.
    pub fn widen_bounds_from(&mut self, prev: &BlockState) {
        self.const_upper.retain(|l, v| prev.const_upper.get(l) == Some(v));
        self.const_lower.retain(|l, v| prev.const_lower.get(l) == Some(v));
        self.signed_ranges.retain(|l, v| prev.signed_ranges.get(l) == Some(v));
    }

    /// Drop what `result` says about its operands, as a comparison or a cast.
    fn forget_description(&mut self, result: Local) {
        for map in [&mut self.lt_facts, &mut self.ge_facts, &mut self.le_facts, &mut self.gt_facts] {
            map.remove(&result);
        }
        for map in [&mut self.const_lt, &mut self.const_le, &mut self.const_gt, &mut self.const_ge] {
            map.remove(&result);
        }
        for map in [
            &mut self.nonzero_if_true,
            &mut self.nonzero_if_false,
            &mut self.finite_if_true,
            &mut self.nan_if_true,
            &mut self.cast_origin,
        ] {
            map.remove(&result);
        }
        self.ne_pair_if_true.remove(&result);
        self.eq_pair_if_true.remove(&result);
    }

    /// `local` is about to hold another value: drop what was concluded from
    /// comparing or casting the old one.
    pub fn forget_derived_from(&mut self, local: Local) {
        self.forget_derived_from_any(|l| l == local);
    }

    /// `forget_derived_from` for every local `gone` accepts, in one pass over
    /// the maps.
    pub fn forget_derived_from_any(&mut self, gone: impl Fn(Local) -> bool) {
        let mut stale = Vec::new();
        for map in [&self.lt_facts, &self.ge_facts, &self.le_facts, &self.gt_facts] {
            stale.extend(map.iter().filter(|(_, l)| gone(**l)).map(|(k, _)| *k));
        }
        for map in [&self.const_lt, &self.const_le, &self.const_gt, &self.const_ge] {
            stale.extend(map.iter().filter(|(_, (l, _))| gone(*l)).map(|(k, _)| *k));
        }
        for map in [
            &self.nonzero_if_true,
            &self.nonzero_if_false,
            &self.finite_if_true,
            &self.nan_if_true,
            &self.cast_origin,
        ] {
            stale.extend(map.iter().filter(|(_, l)| gone(**l)).map(|(k, _)| *k));
        }
        for map in [&self.ne_pair_if_true, &self.eq_pair_if_true] {
            stale.extend(
                map.iter().filter(|(_, (a, b))| gone(*a) || gone(*b)).map(|(k, _)| *k),
            );
        }
        for result in stale {
            self.stale_results.insert(result);
            self.forget_description(result);
        }
        self.bounded.retain(|&l| !gone(l));
        self.bounded_or_eq.retain(|&l| !gone(l));
        self.eq_locals.retain(|&(a, b)| !gone(a) && !gone(b));
        self.keys_are_ne.retain(|&(a, b)| !gone(a) && !gone(b));
        for bounds in [&mut self.index_bounded_for, &mut self.index_bounded_or_eq_for] {
            bounds.retain(|&(index, _)| !gone(index));
        }
        // `[i, j]` holds the old `i`, whatever is later proven of the new one.
        self.array_components.retain(|_, components| !components.iter().any(|&l| gone(l)));
    }

    /// Drop everything known about the value in `local`. Facts about `local`
    /// as a collection are handled by `forget_collection_facts`.
    pub fn forget_value_facts(&mut self, local: Local) {
        self.forget_derived_from(local);
        self.forget_description(local);
        self.const_upper.remove(&local);
        self.const_lower.remove(&local);
        self.nonzero.remove(&local);
        self.finite.remove(&local);
        self.fd_origin.remove(&local);
        self.array_components.remove(&local);
        self.len_of.remove(&local);
        self.cap_of.remove(&local);
        for map in [&mut self.lt_for, &mut self.le_for] {
            map.retain(|_, (index, _)| *index != local);
        }
    }

    pub fn forget_signed_value(&mut self, local: Local) {
        self.signed_ranges.remove(&local);
        self.signed_comparisons.remove(&local);
        self.signed_comparisons.retain(|_, (operand, _, _)| *operand != local);
    }

    /// Proven lower bound on `coll.len()` on all reaching paths: 1 if `coll`
    /// is in `nonempty` (`if !s.is_empty()`), or from any `len()` result
    /// attributed to `coll` (via `len_of`) that is proven ≥ k (`const_lower`)
    /// or ≠ 0 (`if s.len() != 0`). Returns 0 when nothing is known.
    pub fn collection_min_len(&self, coll: Local) -> u64 {
        let from_is_empty = u64::from(self.nonempty.contains(&coll));
        let from_len = self.len_of
            .iter()
            .filter(|&(_, &c)| c == coll)
            .map(|(&len_l, _)| {
                let lb = self.const_lower.get(&len_l).copied().unwrap_or(0);
                if self.nonzero.contains(&len_l) { lb.max(1) } else { lb }
            })
            .max()
            .unwrap_or(0);
        from_is_empty.max(from_len)
    }

    /// Drop collection facts for a potentially changed local. Saved lengths
    /// and comparisons keep their values but no longer describe the collection.
    pub fn forget_collection_facts(&mut self, local: Local) {
        self.has_spare.remove(&local);
        self.is_full.remove(&local);
        self.nonempty.remove(&local);
        for map in [
            &mut self.len_of,
            &mut self.cap_of,
            &mut self.nonempty_if_false,
            &mut self.spare_if_true,
            &mut self.spare_if_false,
            &mut self.full_if_true,
            &mut self.full_if_false,
        ] {
            map.retain(|key, collection| *key != local && *collection != local);
        }
        for map in [&mut self.lt_for, &mut self.le_for] {
            map.retain(|comparison, (index, collection)| {
                *comparison != local && *index != local && *collection != local
            });
        }
        for bounds in [&mut self.index_bounded_for, &mut self.index_bounded_or_eq_for] {
            bounds.retain(|&(index, collection)| index != local && collection != local);
        }
    }

    pub fn forget_collection_facts_through(&mut self, local: Local) {
        self.forget_collection_facts(local);
        let base = self.deref_base(local);
        if base != local {
            self.forget_collection_facts(base);
        }
        if let Some(targets) = self.collection_write_targets.get(&local).cloned() {
            for target in targets {
                self.forget_collection_facts(target);
            }
        }
    }

    /// Returns `true` if the constant index `k` is proven `< coll.len()` on all
    /// reaching paths — e.g. `get_unchecked(0)` under `if s.len() != 0`.
    pub fn const_index_in_bounds(&self, coll: Local, k: u64) -> bool {
        k < self.collection_min_len(coll)
    }

    /// Proven constant upper bound for `local` (i.e. `local ≤ bound`), or `None`.
    pub fn local_upper_bound(&self, local: Local) -> Option<u64> {
        self.const_upper.get(&local).copied()
    }

    /// Proven constant lower bound for `local` (i.e. `local ≥ bound`), or `None`.
    pub fn local_lower_bound(&self, local: Local) -> Option<u64> {
        self.const_lower.get(&local).copied()
    }

    /// Returns `true` if the collection in `local` was proven to be exactly full
    /// (`len == capacity`) on all reaching paths — e.g. guarded by
    /// `if v.len() == v.capacity() { v.into_inner_unchecked() }`. Used to
    /// suppress the "must be full" unchecked APIs.
    pub fn collection_is_full(&self, local: Local) -> bool {
        self.is_full.contains(&local)
    }

    /// Resolve a (possibly reborrowed) local to the base collection local it
    /// borrows, following a short `ref_base` chain. Returns `local` itself if it is
    /// not a tracked reborrow.
    pub fn deref_base(&self, local: Local) -> Local {
        // Follow a short chain (`r = &mut v; t = &mut *r`) so a mutation
        // through a reborrow of a named borrow is attributed to `v`.
        let mut cur = local;
        for _ in 0..4 {
            match self.ref_base.get(&cur) {
                Some(&next) if next != cur => cur = next,
                _ => break,
            }
        }
        cur
    }

    /// Returns `true` if `a` and `b` are proven == on ALL reaching paths — e.g.
    /// from `if a == b` or `assert_eq!(a, b)`. Also looks through one level of
    /// integer cast so that `k as isize` is recognised as equal to the `k` source.
    pub fn locals_are_eq(&self, a: Local, b: Local) -> bool {
        if a == b { return true; }
        let canon = |x: Local, y: Local| if x.index() <= y.index() { (x, y) } else { (y, x) };
        if self.eq_locals.contains(&canon(a, b)) { return true; }
        let a0 = self.cast_origin.get(&a).copied();
        let b0 = self.cast_origin.get(&b).copied();
        match (a0, b0) {
            (Some(sa), _) if sa == b => true,
            (_, Some(sb)) if sb == a => true,
            (Some(sa), Some(sb)) if sa == sb => true,
            (Some(sa), _) => self.eq_locals.contains(&canon(sa, b)),
            (_, Some(sb)) => self.eq_locals.contains(&canon(a, sb)),
            _ => false,
        }
    }

    /// Returns `true` if `a` and `b` are proven ≠ on ALL reaching paths — e.g.
    /// from an explicit `if key1 != key2` guard. Looks through `ref_base` one
    /// hop so that `[&k1, &k2]` array components suppress correctly when the
    /// `!=` was on the referent locals (`k1`, `k2`) not the ref temporaries.
    pub fn locals_are_ne(&self, a: Local, b: Local) -> bool {
        let canon = |x: Local, y: Local| {
            if x.index() <= y.index() { (x, y) } else { (y, x) }
        };
        if self.keys_are_ne.contains(&canon(a, b)) { return true; }
        let a0 = self.ref_base.get(&a).copied();
        let b0 = self.ref_base.get(&b).copied();
        match (a0, b0) {
            (Some(sa), _) if self.keys_are_ne.contains(&canon(sa, b)) => true,
            (_, Some(sb)) if self.keys_are_ne.contains(&canon(a, sb)) => true,
            (Some(sa), Some(sb)) => self.keys_are_ne.contains(&canon(sa, sb)),
            _ => false,
        }
    }

    /// Returns the ordered component locals for an array/tuple aggregate, or
    /// `None` if `local` was not recorded as an aggregate with all-local elements.
    /// Used to decompose multi-dimensional ndarray/simd index locals into scalar
    /// components that can each be checked with `local_is_bounded`.
    pub fn array_components_of(&self, local: Local) -> Option<&Vec<Local>> {
        self.array_components.get(&local)
    }

    /// Returns `true` if `local` is a fully bounded index on ALL reaching paths:
    /// either a directly bounded scalar (`local_is_bounded`) or an array/tuple
    /// aggregate whose every component local is bounded. Drives suppression in
    /// the `unsafe_fn_call` backstop for multi-dimensional APIs like ndarray `uget`.
    pub fn index_is_fully_bounded(&self, local: Local) -> bool {
        if let Some(components) = self.array_components.get(&local) {
            !components.is_empty() && components.iter().all(|&c| self.local_is_bounded(c))
        } else {
            self.local_is_bounded(local)
        }
    }

    /// Returns `true` if `local` holds a raw fd integer produced by
    /// `into_raw_fd/socket/handle` on ALL reaching paths — the canonical
    /// transfer pattern; the corresponding `from_raw_fd` is safe.
    pub fn fd_was_transferred(&self, local: Local) -> bool {
        self.fd_origin.contains(&local)
    }

    /// Returns `true` when `local` is a `MaybeUninit<T>` that is provably fully
    /// initialized on all reaching paths — set by `MaybeUninit::new`, `zeroed`,
    /// `write`, or by completing all struct-field writes via `as_mut_ptr`.
    pub fn local_is_maybeuninit_initialized(&self, local: Local) -> bool {
        matches!(self.init.get(&local), Some(InitState::Initialized))
    }

    /// Returns `true` if `local` holds a raw fd integer that was already
    /// consumed by a previous `from_raw_fd/socket/handle` call on ANY reaching
    /// path — a second `from_raw_*` on the same integer is double-ownership.
    pub fn fd_is_consumed(&self, local: Local) -> bool {
        self.fd_consumed.contains(&local)
    }

    /// Classifies whether using the pointer in `local` is a use-after-free.
    /// An object is "freed" once its backing allocation's ownership was handed
    /// off: `Reconstituted` (a `from_raw`/consuming call took it). `MaybeFreed`
    /// means freed on at least one joined control-flow path. `Escaped` is NOT
    /// freed — its provenance is merely unknown, so using it is not provably a
    /// UAF and must not be flagged.
    pub fn freed_kind(&self, local: Local) -> FreedKind {
        let objs: Vec<_> = self.objects_for(local).collect();
        if objs.is_empty() {
            return FreedKind::NotFreed;
        }
        let mut any_freed = false;
        let mut all_reconstituted = true;
        for id in &objs {
            match self.heap.get(id) {
                Some(HeapState::Reconstituted) => any_freed = true,
                Some(HeapState::MaybeFreed) => {
                    any_freed = true;
                    all_reconstituted = false;
                }
                _ => all_reconstituted = false,
            }
        }
        match (any_freed, all_reconstituted) {
            (true, true) => FreedKind::Definite,
            (true, false) => FreedKind::Potential,
            _ => FreedKind::NotFreed,
        }
    }
}

/// Result of [`BlockState::freed_kind`]: whether dereferencing a pointer is a
/// use-after-free.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FreedKind {
    /// No tracked object is freed (or the pointer is untracked / escaped).
    NotFreed,
    /// Every tracked object was reconstituted on all paths — a definite UAF.
    Definite,
    /// Freed on some path / some object — a potential UAF.
    Potential,
}
