#![feature(rustc_private)]

// The library is linked into san-driver, which brings rustc_driver; a unit-test
// binary has to pull the compiler's dylib in itself.
#[cfg(test)]
extern crate rustc_driver;
extern crate rustc_hir;
extern crate rustc_lexer;
#[cfg(test)]
extern crate rustc_interface;
extern crate rustc_middle;
extern crate rustc_session;
extern crate rustc_span;
extern crate rustc_target;

use rustc_hir::def::DefKind;
use rustc_hir::def_id::LOCAL_CRATE;
use rustc_middle::mir;
use rustc_middle::ty::TyCtxt;

pub mod analysis;
pub mod checkers;
pub mod contracts;
pub mod identity;
pub mod items;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
    Info,
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub rule_id: &'static str,
    pub severity: Severity,
    pub span: rustc_span::Span,
    pub message: String,
}

/// Unified checker trait. Every checker receives pre-computed flow results so
/// it can optionally suppress findings that flow analysis shows are safe.
/// `check_crate` is for whole-crate HIR passes (impl-block analysis, etc.).
pub trait Checker: Send + Sync {
    fn check<'tcx>(
        &self,
        tcx: TyCtxt<'tcx>,
        body: &mir::Body<'tcx>,
        flow: &analysis::FlowResults,
    ) -> Vec<Finding> {
        let _ = (tcx, body, flow);
        Vec::new()
    }

    /// [`Checker::check`], with the contract each finding reports, if any:
    /// two contracts applied at one position are separate findings.
    fn check_by_contract<'tcx>(
        &self,
        tcx: TyCtxt<'tcx>,
        body: &mir::Body<'tcx>,
        flow: &analysis::FlowResults,
    ) -> Vec<(Option<contracts::eval::Applied>, Finding)> {
        self.check(tcx, body, flow).into_iter().map(|f| (None, f)).collect()
    }

    fn check_crate<'tcx>(&self, tcx: TyCtxt<'tcx>) -> Vec<Finding> {
        let _ = tcx;
        Vec::new()
    }

    /// Opt in to silencing the `unsafe_fn_call` backstop at the calls this
    /// checker examines (flags when flow proves nothing). Return `true` only
    /// if every suppression this checker makes discharges the callee's whole
    /// safety contract; a checker that proves part of it (e.g. the data
    /// pointer of `Waker::from_raw` but not the vtable) must leave the
    /// backstop in place.
    fn proves_whole_contract(&self) -> bool {
        false
    }
}

static CHECKERS: &[&(dyn Checker + Sync)] = &[
    &checkers::arc_from_raw::ArcFromRaw,
    &checkers::clone_to_uninit_impl::CloneToUninitImpl,
    &checkers::global_alloc_impl::GlobalAllocImpl,
    &checkers::assume_init::AssumeInit,
    &checkers::atomic_from_ptr::AtomicFromPtr,
    &checkers::box_from_raw::BoxFromRaw,
    // Contract-driven checks (contracts/std.toml): char_from_u32_unchecked,
    // ctlz_nonzero, split_at_unchecked, vec_set_len, unchecked_cast.
    &contracts::ContractChecker::COMPLETE,
    &contracts::ContractChecker::PARTIAL,
    &checkers::cstr_from_ptr::CStrFromPtr,
    &checkers::hint_assert_unchecked::HintAssertUnchecked,
    &checkers::cstring_as_ptr::CStringAsPtr,
    &checkers::layout_unchecked::LayoutUnchecked,
    &checkers::manually_drop::ManuallyDropOps,
    &checkers::mem_forget::MemForget,
    &checkers::mem_transmute::MemTransmute,
    &checkers::mem_transmute_copy::MemTransmuteCopy,
    &checkers::mem_uninitialized::MemUninitialized,
    &checkers::mem_zeroed_generic::MemZeroedGeneric,
    &checkers::missing_send_sync_bounds::MissingSendSyncBounds,
    &checkers::nonnull_deref::NonNullDeref,
    &checkers::osstr_encoded_bytes::OsStrEncodedBytes,
    &checkers::nonnull_new_unchecked::NonNullNewUnchecked,
    &checkers::nonzero_new_unchecked::NonZeroNewUnchecked,
    &checkers::pin_new_unchecked::PinNewUnchecked,
    &checkers::ptr_arith::PtrArith,
    &checkers::ptr_as_ref::PtrAsRef,
    &checkers::ptr_copy::PtrCopy,
    &checkers::ptr_drop_in_place::PtrDropInPlace,
    &checkers::ptr_read::PtrRead,
    &checkers::ptr_write::PtrWrite,
    &checkers::raw_allocator::RawAllocator,
    &checkers::raw_ptr_deref::RawPtrDeref,
    &checkers::raw_fd::RawFd,
    &checkers::slice_align_to::SliceAlignTo,
    &checkers::slice_from_raw_parts::SliceFromRawParts,
    &checkers::slice_get_unchecked::SliceGetUnchecked,
    &checkers::str_from_utf8_unchecked::StrFromUtf8Unchecked,
    &checkers::str_mutation::StrMutation,
    &checkers::thread_spawn_unchecked::ThreadSpawnUnchecked,
    &checkers::union_field::UnionField,
    &checkers::unchecked_int_arith::UncheckedIntArith,
    &checkers::unreachable_unchecked::UnreachableUnchecked,
    &checkers::unwrap_unchecked::UnwrapUnchecked,
    &checkers::inline_asm::InlineAsm,
    &checkers::into_raw::IntoRaw,
    &checkers::pre_exec::PreExec,
    &checkers::ptr_provenance::PtrProvenance,
    &checkers::static_mut::StaticMut,
    &checkers::unsafecell_get::UnsafeCellGet,
    &checkers::vec_from_raw_parts::VecFromRawParts,
    &checkers::waker_from_raw::WakerFromRaw,
    &checkers::cstr_from_bytes_unchecked::CStrFromBytesUnchecked,
    &checkers::cstring_from_raw::CStringFromRaw,
    &checkers::foreign_fn::ForeignFn,
    &checkers::string_from_raw_parts::StringFromRawParts,
    &checkers::float_to_int_unchecked::FloatToIntUnchecked,
    &checkers::ptr_from_raw_parts::PtrFromRawParts,
    &checkers::clone_to_uninit_call::CloneToUninitCall,
    &checkers::layout_for_value_raw::LayoutForValueRaw,
    &checkers::trusted_len_impl::TrustedLenImpl,
    &checkers::trusted_step_impl::TrustedStepImpl,
    &checkers::allocator_impl::AllocatorImpl,
    &checkers::unsafe_fn_call::UnsafeFnCall,
    &checkers::unsafe_fn_ptr::UnsafeFnPtr,
    &checkers::slice_chunks_unchecked::SliceChunksUnchecked,
    &checkers::slice_disjoint_unchecked::SliceDisjointUnchecked,
    &checkers::slice_swap_unchecked::SliceSwapUnchecked,
    &checkers::downcast_unchecked::DowncastUnchecked,
    &checkers::borrowed_cursor_advance::BorrowedCursorAdvance,
    &checkers::env_set_var::EnvSetVar,
    &checkers::ptr_swap::PtrSwap,
    &checkers::mem_size_of_val_raw::MemSizeOfValRaw,
    &checkers::allocator_methods::AllocatorMethods,
    &checkers::arch_intrinsic::ArchIntrinsic,
    &checkers::simd_unchecked::SimdUnchecked,
    &checkers::refcell_unsafe::RefCellUnsafe,
    &checkers::ascii_unchecked::AsciiUnchecked,
    &checkers::unsafe_pinned::UnsafePinned,
    &checkers::target_feature_call::TargetFeatureCall,
    &checkers::ptr_as_ref_unchecked::PtrAsRefUnchecked,
    &checkers::unsafecell_access::UnsafeCellAccess,
    &checkers::btree_cursor_unchecked::BTreeCursorUnchecked,
    &checkers::naked_fn::NakedFn,
    &checkers::from_bytes_unchecked::FromBytesUnchecked,
    &checkers::arc_get_mut_unchecked::ArcGetMutUnchecked,
    &checkers::binary_heap_unsafe::BinaryHeapUnsafe,
    &checkers::arc_strong_count::ArcStrongCount,
    &checkers::cstring_from_vec_unchecked::CStringFromVecUnchecked,
    &checkers::fast_float_arith::FastFloatArith,
    &checkers::va_list::VaListNextArg,
    &checkers::volatile_intrinsics::VolatileIntrinsics,
    &checkers::step_unchecked::StepUnchecked,
    &checkers::atomic_ptr_arith::AtomicPtrArith,
    &checkers::lock_api_unsafe::LockApiUnsafe,
    &checkers::memmap_unsafe::MemmapUnsafe,
    &checkers::mutex_assume_poisoned::MutexAssumeUnpoisoned,
    &checkers::bytes_buf::BytesBuf,
    &checkers::crossbeam_epoch::CrossbeamEpoch,
    &checkers::push_unchecked::PushUnchecked,
    &checkers::ndarray_unchecked::NdarrayUnchecked,
    &checkers::hashbrown_raw::HashbrownRaw,
    &checkers::smallvec_unchecked::SmallVecUnchecked,
    &checkers::rkyv_unchecked::RkyvUnchecked,
    &checkers::parking_lot_core_park::ParkingLotCorePark,
    &checkers::nix_mman::NixMman,
    &checkers::heapless_unchecked::HeaplessUnchecked,
    &checkers::nix_fork::NixFork,
    &checkers::triomphe_unchecked::TriompheUnchecked,
    &checkers::nalgebra_unchecked::NalgebraUnchecked,
    &checkers::zerocopy_unchecked::ZerocopyUnchecked,
    &checkers::bitvec_unchecked::BitvecUnchecked,
    &checkers::matrixmultiply_unchecked::MatrixmultiplyUnchecked,
    &checkers::hashbrown_map_unchecked::HashbrownMapUnchecked,
    &checkers::psm_unsafe::PsmUnsafe,
    &checkers::arrayvec_unchecked::ArrayvecUnchecked,
    &checkers::signal_hook_unsafe::SignalHookUnsafe,
    &checkers::socket2_unsafe::Socket2Unsafe,
    &checkers::bytemuck_unsafe_impl::BytemuckUnsafeImpl,
    &checkers::zerovec_unchecked::ZerovecUnchecked,
    &checkers::log_racy::LogRacy,
    &checkers::yoke_replace_cart::YokeReplaceCart,
    &checkers::http_unchecked::HttpUnchecked,
    &checkers::time_tz_unchecked::TimeTzUnchecked,
    &checkers::rustix_unsafe::RustixUnsafe,
    &checkers::typed_arena_unchecked::TypedArenaUnchecked,
    // Interprocedural precondition propagation: fires at call sites where a
    // callee has implicit unsafe preconditions not met by the caller.
    &checkers::precond_propagation::PrecondPropagation,
    // Cast-away-const aliased mutation: *const T → *mut T + write = UB.
    &checkers::cast_away_const::CastAwayConst,
    // Lifetime extension via transmute: &'a T → &'static T.
    &checkers::transmute_lifetime::TransmuteLifetime,
    // Allocation-size arithmetic overflow: n * size_of::<T>() may wrap.
    &checkers::alloc_size_overflow::AllocSizeOverflow,
    // Flow-sensitive checkers (use flow results for precise detection).
    &checkers::flow::ownership::OwnershipProtocol,
    &checkers::flow::epoch_guard::EpochGuard,
    &checkers::flow::lock_state::LockState,
];

pub fn debug_print_all_paths(tcx: TyCtxt<'_>) {
    use rustc_middle::mir::TerminatorKind;
    // `SAN_DEBUG_PATHS=std::sync::Arc::from_raw,<*mut T>::add` resolves the
    // listed `items` patterns instead of listing callees.
    if let Ok(list) = std::env::var("SAN_DEBUG_PATHS") {
        if list.contains("::") {
            for pat in list.split(',') {
                let pat = pat.trim().trim_start_matches('?');
                let found = items::debug_resolve(tcx, pat);
                let descs: Vec<_> = found.iter().map(|&d| tcx.def_path_str(d)).collect();
                eprintln!("RESOLVE: {pat} => {descs:?}");
            }
            return;
        }
    }
    for &local_def_id in tcx.mir_keys(()).iter() {
        let def_id = local_def_id.to_def_id();
        match tcx.def_kind(def_id) {
            DefKind::Fn | DefKind::AssocFn | DefKind::Closure | DefKind::SyntheticCoroutineBody => {}
            _ => continue,
        }
        let body = tcx.optimized_mir(def_id);
        for block_data in body.basic_blocks.iter() {
            let terminator = &block_data.terminator;
            let TerminatorKind::Call { func, .. } = &terminator.kind else { continue };
            let Some((callee_def_id, _)) = func.const_fn_def() else { continue };
            let path = tcx.def_path_str(callee_def_id);
            let desc = items::describe(tcx, callee_def_id);
            eprintln!("CALL: {path}  =>  {desc}");
        }
    }
}

/// Well-known std functions that return a pointer with the same provenance as
/// their first argument — i.e. `alias_of_param = Some(0)`. Two groups:
///   • owned-buffer accessors (`Vec`/slice/`String` `as_ptr`/`as_mut_ptr`)
///   • pointer-arithmetic / transforms that preserve provenance: `ptr::add/sub/offset`,
///     `NonNull` wrap/unwrap/cast, `slice::from_raw_parts*`.
/// Used to seed a cross-crate alias-of-param effect that the bounded summary
/// computation cannot derive, and to handle the fallback path (no summary available).
pub fn is_owned_buffer_accessor(item: &items::Item<'_>) -> bool {
    use analysis::transfer::PTR_CASTS;
    use items::{NON_NULL, SLICE, STRING, VEC};
    let buffer_accessor =
        item.name_in(&["as_mut_ptr", "as_ptr"]) && item.owner_in(&[VEC, SLICE, STRING]);
    let nonnull_transform = item.owner_is(NON_NULL)
        && (item.name_in(&["as_ptr", "new_unchecked", "new", "as_mut", "as_ref"])
            || item.name_in(PTR_CASTS));
    let raw_ptr_transform = item.on_raw_ptr()
        && (item.name_in(&[
            "offset",
            "add",
            "sub",
            "byte_offset",
            "byte_add",
            "byte_sub",
            "wrapping_offset",
            "wrapping_add",
            "wrapping_sub",
            "wrapping_byte_offset",
            "wrapping_byte_add",
            "wrapping_byte_sub",
        ]) || item.name_in(PTR_CASTS));
    let slice_build =
        item.is_any(&["std::slice::from_raw_parts", "std::slice::from_raw_parts_mut"]);
    // ptr::from_raw_parts / from_raw_parts_mut: assemble a fat (wide) pointer from a
    // thin data pointer + metadata. The data pointer's allocation identity is preserved
    // in the fat pointer — propagating points_to lets freed_kind fire on trait-object or
    // slice pointers built from stale thin pointers.
    // ptr.with_metadata_of(meta): copies ptr's address + meta's metadata; identity
    // tracks ptr (arg0), not meta.
    let fat_ptr_build = item.is_any(&["std::ptr::from_raw_parts", "std::ptr::from_raw_parts_mut"])
        || (item.name_is("with_metadata_of") && item.on_raw_ptr());
    // RawWaker::new(data, vtable) wraps a raw data pointer into an opaque struct;
    // propagating the data pointer's points_to through to the RawWaker enables
    // freed_kind detection when the waker is constructed from a freed pointer.
    let raw_waker = item.is("std::task::RawWaker::new");
    buffer_accessor || nonnull_transform || raw_ptr_transform || slice_build || fat_ptr_build || raw_waker
}

/// What [`run_checks`] found in one crate.
pub struct Report {
    pub findings: Vec<identity::Diagnostic>,
    /// Contract preconditions that are neither checked nor named by a finding,
    /// one entry per call. Empty unless asked for.
    pub unresolved: Vec<identity::Diagnostic>,
}

pub fn run_checks(tcx: TyCtxt<'_>, list_unresolved: bool) -> Report {
    let name = tcx.crate_name(LOCAL_CRATE);
    eprintln!("san: analyzing crate `{name}`");

    let mut findings = Vec::new();

    // Collect all local fn DefIds for reuse across passes.
    let local_fns: Vec<_> = tcx
        .mir_keys(())
        .iter()
        .filter_map(|&id| {
            let def_id = id.to_def_id();
            matches!(
                tcx.def_kind(def_id),
                DefKind::Fn
                    | DefKind::AssocFn
                    | DefKind::Closure
                    | DefKind::SyntheticCoroutineBody
            )
            .then_some(def_id)
        })
        .collect();

    // Cross-crate summaries: also summarize external callees whose MIR is
    // exported (generic / `#[inline]` fns — std ships MIR for these). This lets
    // a consume / alias-of-param effect resolve across a crate boundary, e.g. a
    // dependency's deallocator or `Vec::as_mut_ptr` handing back self's buffer.
    // Bounded by breadth (depth from local code) and a hard cap so we never try
    // to drag in all of std.
    const MAX_EXTERNAL_DEPTH: usize = 2;
    const MAX_EXTERNAL_FNS: usize = 600;
    let mut to_summarize: Vec<rustc_hir::def_id::DefId> = local_fns.clone();
    {
        use rustc_middle::mir::TerminatorKind;
        let mut in_set: std::collections::HashSet<_> = local_fns.iter().copied().collect();
        let mut frontier = local_fns.clone();
        let mut ext_count = 0usize;
        for _ in 0..MAX_EXTERNAL_DEPTH {
            if ext_count >= MAX_EXTERNAL_FNS {
                break;
            }
            let mut next = Vec::new();
            for &def_id in &frontier {
                for bb in tcx.optimized_mir(def_id).basic_blocks.iter() {
                    let term = &bb.terminator;
                    let TerminatorKind::Call { func, .. } = &term.kind else { continue };
                    let Some((callee, _)) = func.const_fn_def() else { continue };
                    if in_set.contains(&callee) || ext_count >= MAX_EXTERNAL_FNS {
                        continue;
                    }
                    if matches!(tcx.def_kind(callee), DefKind::Fn | DefKind::AssocFn)
                        && tcx.is_mir_available(callee)
                    {
                        in_set.insert(callee);
                        to_summarize.push(callee);
                        next.push(callee);
                        ext_count += 1;
                    }
                }
            }
            frontier = next;
            if frontier.is_empty() {
                break;
            }
        }
    }

    // Interprocedural summary computation by chaotic iteration to a fixpoint.
    // Each round recomputes every function's summary against the previous
    // round's snapshot, so effects propagate one extra call level per round:
    // round 1 resolves leaves, round 2 their callers, and so on. A deep
    // consuming chain `a -> b -> c -> Box::from_raw` needs as many rounds as it
    // is deep, which the fixed 2-pass scheme could not reach. We iterate until
    // the summary map stops changing, capped to bound cost on large crates.
    const MAX_SUMMARY_ROUNDS: usize = 8;
    let mut summaries = analysis::SummaryMap::new();
    for _ in 0..MAX_SUMMARY_ROUNDS {
        let snap = summaries.clone();
        for &def_id in &to_summarize {
            let body = tcx.optimized_mir(def_id);
            let flow = analysis::compute_flow_for_summary(tcx, body, &snap);
            let mut s = analysis::summary::extract_summary(tcx, body, &flow);
            // For EXTERNAL functions we trust only the structurally-safe
            // `returns_alias_of_param` effect. The consume (`Reconstituted`) and
            // `returns_raw_owned` effects are unsound to propagate across a crate
            // boundary blindly: an external fn that internally calls `from_raw`
            // (e.g. `Arc::decrement_strong_count`) does NOT necessarily consume
            // the caller's pointer — refcount semantics keep it valid — so
            // trusting that would produce false double-frees in correct code.
            if !def_id.is_local() {
                s.param_effects.clear();
                s.returns_raw_owned = false;
                let path = items::item(tcx, def_id);
                // Curated knowledge for std's owned-buffer accessors, whose real
                // provenance chain (Vec -> RawVec -> Unique -> NonNull) is deeper
                // than the summary depth cap: they return a pointer into `self`'s
                // owned allocation, so the result aliases parameter 0.
                if is_owned_buffer_accessor(&path) {
                    s.returns_alias_of_param = Some(0);
                }
                // Only preserve `returns_ptr_of_param` for identity pointer operations
                // (ptr::cast, NonNull::cast, NonNull::new_unchecked, NonNull::new).
                // Pointer-arithmetic functions like ptr::sub/add stabilise cross-crate
                // summaries in unexpected ways — they keep wrapper functions' Reconstituted
                // effects alive across chaotic-iteration rounds, causing false owner-aliased-
                // free positives in correct code (e.g. bytes::rebuild_vec).
                let is_ptr_cast =
                    path.name_in(analysis::transfer::PTR_CASTS) && path.on_ptr_like();
                // NonNull::new_unchecked / NonNull::new wrap a raw pointer in a NonNull;
                // raw-ownership tracking must survive so returning the NonNull or a struct
                // containing it is not falsely flagged as a memory leak.
                let is_nonnull_wrap = path.is_method(items::NON_NULL, &["new_unchecked", "new"]);
                if !is_ptr_cast && !is_nonnull_wrap {
                    s.returns_ptr_of_param = None;
                }
            }
            if !s.param_effects.is_empty()
                || s.returns_raw_owned
                || s.returns_alias_of_param.is_some()
                || s.returns_ptr_of_param.is_some()
                || s.reallocs_param.is_some()
            {
                summaries.insert(def_id, s);
            } else {
                summaries.remove(&def_id);
            }
        }
        if summaries == snap {
            break;
        }
    }

    // Crate-level (HIR) checks — flow is not applicable here.
    for checker in CHECKERS {
        findings.extend(checker.check_crate(tcx).into_iter().map(|f| (None, f)));
    }

    // Per-body MIR checks. Flow is computed once per body and passed to every
    // checker so they can optionally suppress findings that flow shows are safe.
    // Wrap the converged summaries in an `Rc` so each `FlowResults` can carry
    // them cheaply to checkers that need interprocedural effects.
    let summaries = std::rc::Rc::new(summaries);

    // Precondition summary pre-pass: identify which function parameters carry
    // implicit unsafe preconditions (because the body calls unsafe operations
    // on them without guards). These summaries let the PrecondPropagation checker
    // fire at call sites in callers, catching "safe API wraps unsafe unsoundly".
    let mut precond_map = analysis::PrecondSummaryMap::new();
    for &def_id in &local_fns {
        let body = tcx.optimized_mir(def_id);
        let flow = analysis::compute_flow(tcx, body, &summaries);
        let ps = analysis::extract_precond_summary(tcx, body, &flow);
        if !ps.is_empty() {
            precond_map.insert(def_id, ps);
        }
    }
    let precond_summaries = std::rc::Rc::new(precond_map);

    // Call sites examined by a checker that opted in (`proves_whole_contract`),
    // whether or not it reported them: the spans it flags when flow proves
    // nothing. The `unsafe_fn_call` backstop stays quiet there — the specific
    // checker either reported the call or proved its whole contract.
    // Keyed on the full span, syntax context included: the copies of one
    // `macro_rules!` call site in different expansions share a byte range but
    // not a context, and proving one of them says nothing about the others.
    let mut examined: std::collections::HashSet<rustc_span::Span> =
        std::collections::HashSet::new();

    let mut obligations = Vec::new();
    for &def_id in &local_fns {
        let body = tcx.optimized_mir(def_id);
        let mut flow = analysis::compute_flow(tcx, body, &summaries);
        if list_unresolved {
            obligations.extend(contracts::eval::obligations(tcx, body, &flow));
        }
        flow.precond_summaries = Some(std::rc::Rc::clone(&precond_summaries));
        let no_facts = analysis::FlowResults::without_facts(body, &summaries);
        for checker in CHECKERS {
            findings.extend(checker.check_by_contract(tcx, body, &flow));
            if !checker.proves_whole_contract() {
                continue;
            }
            examined.extend(
                checker
                    .check(tcx, body, &no_facts)
                    .iter()
                    .filter(|f| f.rule_id != "unsafe_fn_call")
                    .map(|f| f.span),
            );
        }
    }

    // Code synthesized by a third-party derive or by `#[global_allocator]` is
    // the macro's, not the user's: drop findings located there (the
    // user-written tokens a macro passes through keep their own, non-expansion
    // spans). A derive written in the project itself is the user's code, so
    // its findings stay.
    findings.retain(|(_, f)| !synthesized_by_macro(tcx, f.span));

    // The backstop stays quiet at a call a whole-contract checker examined
    // (it either reported the call or proved it safe). Done before the
    // deduplication below, which would otherwise let an examined copy of a
    // macro call site stand in for an unexamined one.
    findings.retain(|(_, f)| f.rule_id != "unsafe_fn_call" || !examined.contains(&f.span));

    // Deduplicate by (rule_id, source position, contract). A single source location is
    // frequently reached by many MIR bodies — e.g. a `get_unchecked_mut` inside
    // a `macro_rules!` body is one source span shared by every macro expansion,
    // and generic helpers are analyzed once per monomorphization. We key on the
    // span's byte range rather than the `Span` itself because each macro
    // expansion carries a distinct `SyntaxContext`: the spans render to the same
    // file:line:col but compare unequal. Byte positions are global within the
    // crate's source map, so (lo, hi) identifies a unique source location.
    // One position can apply several contracts of a rule (a macro used on a
    // `str` and on a slice), whose preconditions differ.
    //
    // The merged spans are kept: each macro expansion among them is one use.
    let position = |contract: &Option<contracts::eval::Applied>, f: &Finding| {
        let contract = contract.as_ref().map(|a| std::ptr::from_ref(a.contract));
        (f.rule_id, f.span.lo(), f.span.hi(), contract)
    };
    let mut copies: std::collections::HashMap<_, Vec<rustc_span::Span>> = Default::default();
    findings.retain(|(contract, f)| {
        let spans = copies.entry(position(contract, f)).or_default();
        spans.push(f.span);
        spans.len() == 1
    });
    let mut findings = findings;

    // `unsafe_fn_call` is a backstop: it should fire only where no more-specific
    // checker already spoke. Drop any of its findings whose call-site span
    // overlaps a finding from another rule (e.g. the `NonNull::as_mut` deref on
    // the same `L::pointers(p).as_mut()` line). Spans overlap when their byte
    // ranges intersect; a method-call span typically contains its receiver call.
    let mut covered: Vec<(rustc_span::BytePos, rustc_span::BytePos)> = findings
        .iter()
        .filter(|(_, f)| f.rule_id != "unsafe_fn_call")
        .map(|(_, f)| (f.span.lo(), f.span.hi()))
        .collect();
    covered.sort();
    findings.retain(|(_, f)| {
        if f.rule_id != "unsafe_fn_call" {
            return true;
        }
        let (lo, hi) = (f.span.lo(), f.span.hi());
        // Keep only if no other-rule span intersects [lo, hi).
        !covered.iter().any(|&(clo, chi)| clo < hi && lo < chi)
    });

    // Unresolved obligations follow the findings' rules for macro code and
    // repeated source positions. Where another body at the same position got a
    // finding for the same contract, that finding names them.
    obligations.retain(|o| !synthesized_by_macro(tcx, o.span));
    let mut seen: std::collections::HashSet<_> =
        obligations.iter().filter(|o| !o.proven).map(|o| o.key()).collect();
    obligations.retain(|o| o.proven && seen.insert(o.key()));
    obligations.sort_by_key(|o| (o.span.lo(), o.span.hi()));
    let unresolved = obligations
        .into_iter()
        .map(|o| {
            let entry = o.entry();
            (Some(o.contract().name.as_str()), entry, o.explanation, Vec::new())
        })
        .collect();
    let findings = findings
        .into_iter()
        .map(|(applied, f)| {
            let spans = copies.remove(&position(&applied, &f)).unwrap_or_default();
            match applied {
                Some(a) => (Some(a.contract.name.as_str()), f, a.explanation, spans),
                None => (None, f, Vec::new(), spans),
            }
        })
        .collect();

    let identities = identity::Identities::new(tcx);
    Report {
        findings: identities.assign("finding", findings),
        unresolved: identities.assign("unresolved", unresolved),
    }
}

/// Returns `true` if `span` lies in code generated by a derive macro from a
/// crate outside the project (std's built-in derives, crates.io or git
/// dependencies, or a known derive crate), or by the built-in
/// `#[global_allocator]` attribute (its allocator shims), at any level of the
/// expansion chain. Derives defined in the project's own crates are its code:
/// their findings are kept.
fn synthesized_by_macro(tcx: TyCtxt<'_>, span: rustc_span::Span) -> bool {
    use rustc_span::hygiene::{ExpnKind, MacroKind};
    let mut sp = span;
    while sp.from_expansion() {
        let data = sp.ctxt().outer_expn_data();
        match data.kind {
            ExpnKind::Macro(MacroKind::Derive, _) if derive_is_third_party(tcx, &data) => {
                return true;
            }
            ExpnKind::Macro(MacroKind::Attr, name) if name.as_str() == "global_allocator" => {
                return true;
            }
            _ => {}
        }
        sp = data.call_site;
    }
    false
}

/// Derive crates whose generated code is trusted wholesale, even when vendored
/// or patched in by path.
const TRUSTED_DERIVE_CRATES: &[&str] = &[
    "bytemuck_derive",
    "rkyv_derive",
    "serde_derive",
    "yoke_derive",
    "zerocopy_derive",
    "zerofrom_derive",
    "zerovec_derive",
];

/// Whether the derive behind `data` comes from outside the project: a std
/// built-in derive, an allowlisted derive crate, or a crate whose sources live
/// in Cargo's registry or git checkouts (a dependency, not a workspace member).
fn derive_is_third_party(tcx: TyCtxt<'_>, data: &rustc_span::hygiene::ExpnData) -> bool {
    let Some(def_id) = data.macro_def_id else { return true };
    let krate = tcx.crate_name(def_id.krate);
    if matches!(krate.as_str(), "core" | "alloc" | "std")
        || TRUSTED_DERIVE_CRATES.contains(&krate.as_str())
    {
        return true;
    }
    if def_id.is_local() {
        return false;
    }
    let file = tcx.sess.source_map().span_to_filename(data.def_site);
    let path = file.prefer_local_unconditionally().to_string();
    path.contains("/.cargo/registry/")
        || path.contains("/.cargo/git/")
        || std::env::var("CARGO_HOME").is_ok_and(|home| !home.is_empty() && path.starts_with(&home))
}
