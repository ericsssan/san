#!/usr/bin/env bash
# Smoke-test runner: builds each fixture with san-driver and checks that
# the expected [san::rule_id] warning appears at least once, and that every
# fixture's findings match the snapshot in fixtures/findings.snap exactly.
# Usage: ./test.sh [--update-snapshot] [fixture_name ...]  (no names = run all)
#   --update-snapshot  rewrite the snapshot lines of the fixtures that ran
#                      instead of comparing against them
set -euo pipefail

REPO="$(cd "$(dirname "$0")" && pwd)"
DRIVER="$REPO/target/debug/san-driver"
FIXTURES_DIR="$REPO/fixtures"

# One `<fixture> <rule>@<file>:<line> <level> [<severity>] <message>` per finding.
# Lines are sorted (LC_ALL=C) and duplicates are kept. Changes to the rule,
# location, severity, message, or number of findings fail the comparison.
SNAPSHOT="$FIXTURES_DIR/findings.snap"
# Fixtures whose findings depend on the target (code under
# #[cfg(target_arch = ..)]). Their snapshot lines are keyed
# `<fixture>@<host triple>`, recorded per platform; a platform with no lines
# for such a fixture is not compared. A platform whose run found nothing
# records `<fixture>@<triple> (none)`.
TARGET_DEPENDENT=" arch_intrinsic naked_fn target_feature_call "
HOST="$(cd "$REPO" && rustc -vV | sed -n 's/^host: //p')"
UPDATE_SNAPSHOT=false
if [[ ${1-} == --update-snapshot ]]; then
    UPDATE_SNAPSHOT=true
    shift
fi
SNAPSHOT_NEW="$(mktemp)"
trap 'rm -f "$SNAPSHOT_NEW"' EXIT

# Map fixture directory name → expected rule id(s) (space-separated).
# Add a row here whenever a new checker gains a fixture.
declare -A EXPECTED=(
    [arc_from_raw]="arc_from_raw"
    [global_alloc_impl]="global_alloc_impl"
    [assume_init]="assume_init"
    [atomic_from_ptr]="atomic_from_ptr"
    [box_from_raw]="box_from_raw"
    [char_from_u32_unchecked]="char_from_u32_unchecked"
    [char_from_u32_unchecked_safe]=""
    [cstr_from_ptr]="cstr_from_ptr"
    [cstring_as_ptr]="cstring_as_ptr"
    [hint_assert_unchecked]="hint_assert_unchecked"
    [inline_asm]="inline_asm"
    [into_raw]="into_raw"
    [layout_unchecked]="layout_unchecked"
    [manually_drop]="manually_drop"
    [mem_forget]="mem_forget"
    [mem_transmute]="mem_transmute"
    [mem_transmute_copy]="mem_transmute_copy"
    [mem_uninitialized]="mem_uninitialized"
    [mem_zeroed_generic]="mem_zeroed_generic"
    [missing_send_sync_bounds]="missing_send_sync_bounds"
    [nonnull_deref]="nonnull_deref"
    [nonnull_new_unchecked]="nonnull_new_unchecked"
    [nonzero_new_unchecked]="nonzero_new_unchecked"
    [nonzero_new_unchecked_safe]=""
    [nonzero_int_types]="nonzero_new_unchecked"
    [nonzero_int_types_safe]=""
    [nonzero_signed_guards]="nonzero_new_unchecked ctlz_nonzero"
    [nonzero_signed_guards_safe]=""
    [nonzero_match]="nonzero_new_unchecked"
    [nonzero_match_safe]=""
    [semantic_value_safe]=""
    [osstr_encoded_bytes]="osstr_encoded_bytes"
    [pin_new_unchecked]="pin_new_unchecked"
    [ptr_arith]="ptr_arith"
    [ptr_as_ref]="ptr_as_ref"
    [pre_exec]="pre_exec"
    [ptr_copy]="ptr_copy"
    [ptr_provenance]="ptr_provenance"
    [ptr_drop_in_place]="ptr_drop_in_place"
    [ptr_read]="ptr_read"
    [ptr_write]="ptr_write"
    [raw_ptr_deref]="raw_ptr_deref"
    [raw_allocator]="raw_allocator"
    [raw_fd]="raw_fd"
    [raw_fd_double_own]="raw_fd"
    [slice_align_to]="slice_align_to"
    [slice_from_raw_parts]="slice_from_raw_parts"
    [slice_get_unchecked]="slice_get_unchecked"
    [slice_get_unchecked_safe]=""
    [static_mut]="static_mut"
    [str_from_utf8_unchecked]="str_from_utf8_unchecked"
    [str_from_raw_parts_uaf]="use_after_free"
    [str_mutation]="str_mutation"
    [thread_spawn_unchecked]="thread_spawn_unchecked"
    [unchecked_int_arith]="unchecked_int_arith"
    [unchecked_int_arith_unbounded]="unchecked_int_arith"
    [maybeuninit_field_init]=""
    [union_field]="union_wrong_field"
    [union_wrong_variant]="union_wrong_field"
    [unsafecell_get]="unsafecell_get"
    [unreachable_unchecked]="unreachable_unchecked"
    [unwrap_unchecked]="unwrap_unchecked"
    [vec_from_raw_parts]="vec_from_raw_parts"
    [vec_set_len]="vec_set_len"
    [vec_set_len_safe]=""
    [waker_from_raw]="waker_from_raw"
    [cstr_from_bytes_unchecked]="cstr_from_bytes_unchecked"
    [cstring_from_raw]="cstring_from_raw"
    [foreign_fn]="foreign_fn"
    [string_from_raw_parts]="string_from_raw_parts"
    [float_to_int_unchecked]="float_to_int_unchecked"
    [ptr_from_raw_parts]="ptr_from_raw_parts"
    [clone_to_uninit_call]="clone_to_uninit_call"
    [clone_to_uninit_uaf]="use_after_free"
    [clone_to_uninit_impl]="clone_to_uninit_impl"
    [layout_for_value_raw]="layout_for_value_raw"
    [trusted_len_impl]="trusted_len_impl"
    [trusted_step_impl]="trusted_step_impl"
    [allocator_impl]="allocator_impl"
    [unsafe_fn_ptr]="unsafe_fn_ptr"
    [unsafe_fn_call]="unsafe_fn_call"
    [use_after_free]="use_after_free"
    [nonnull_uaf]="use_after_free"
    [ptr_arith_uaf]="use_after_free"
    [cross_fn_double_free]="use_after_free"
    [xcrate_buffer_uaf]="use_after_free"
    [fnptr_uaf]="use_after_free"
    [realloc_use_after]="use_after_free"
    [wrapper_realloc_uaf]="use_after_free"
    [slice_chunks_unchecked]="slice_chunks_unchecked"
    [split_at_unchecked]="split_at_unchecked"
    [contract_shared_site]="split_at_unchecked"
    [slice_disjoint_unchecked]="disjoint_unchecked_mut"
    [slice_disjoint_unchecked_safe]=""
    [slice_swap_unchecked]="slice_swap_unchecked"
    [ascii_unchecked]="ascii_unchecked"
    [unsafe_pinned]="unsafe_pinned"
    [target_feature_call]="target_feature_call"
    [downcast_unchecked]="downcast_unchecked"
    [borrowed_cursor_advance]="borrowed_cursor_advance"
    [env_set_var]="env_set_var"
    [env_set_var_concurrent]="env_set_var"
    [ptr_swap]="ptr_swap"
    [mem_size_of_val_raw]="mem_size_of_val_raw"
    [allocator_methods]="allocator_methods"
    [arch_intrinsic]="arch_intrinsic"
    [simd_unchecked]="simd_unchecked"
    [refcell_unsafe]="refcell_unsafe"
    [ptr_as_ref_unchecked]="ptr_as_ref_unchecked"
    [unsafecell_access]="unsafecell_access"
    [btree_cursor_unchecked]="btree_cursor_unchecked"
    [naked_fn]="naked_fn"
    [hashmap_disjoint_unchecked]="disjoint_unchecked_mut"
    [arc_get_mut_unchecked]="arc_get_mut_unchecked"
    [binary_heap_unsafe]="binary_heap_unsafe"
    [arc_strong_count]="arc_strong_count"
    [cstring_from_vec_unchecked]="cstring_from_vec_unchecked"
    [fast_float_arith]="fast_float_arith"
    [ctlz_nonzero]="ctlz_nonzero"
    [va_list]="va_list"
    [volatile_intrinsics]="volatile_intrinsics"
    [volatile_intrinsics_uaf]="use_after_free"
    [step_unchecked]="step_unchecked"
    [atomic_ptr_arith]="atomic_ptr_arith"
    [lock_api_unsafe]="lock_api_unsafe"
    [memmap_unsafe]="memmap_unsafe"
    [mutex_assume_poisoned]="mutex_clear_poison"
    [bytes_buf]="bytes_buf"
    [crossbeam_epoch]="crossbeam_epoch"
    [push_unchecked]="push_unchecked"
    [push_unchecked_safe]=""
    [ndarray_unchecked]="ndarray_unchecked"
    [ndarray_unchecked_safe]=""
    [hashbrown_raw]="hashbrown_raw"
    [hashbrown_raw_safe]=""
    [smallvec_unchecked]="smallvec_unchecked"
    [smallvec_unchecked_safe]=""
    [rkyv_unchecked]="rkyv_unchecked"
    [parking_lot_core_park]="parking_lot_core_park"
    [nix_mman]="nix_mman"
    [heapless_unchecked]="heapless_unchecked"
    [heapless_unchecked_safe]=""
    [not_nan_unchecked]="nonzero_new_unchecked"
    [not_nan_unchecked_safe]=""
    [nix_fork]="nix_fork"
    [spin_unsafe]="lock_api_unsafe"
    [triomphe_unchecked]="triomphe_unchecked"
    [triomphe_arc_from_raw]="triomphe_unchecked"
    [nalgebra_unchecked]="nalgebra_unchecked"
    [zerocopy_unchecked]="zerocopy_unchecked"
    [regex_automata_unchecked]="from_bytes_unchecked"
    [bitvec_unchecked]="bitvec_unchecked"
    [workspace_derive]="slice_get_unchecked"
    [matrixmultiply_unchecked]="matrixmultiply_unchecked"
    [matrixmultiply_unchecked_safe]=""
    [hashbrown_map_unchecked]="hashbrown_map_unchecked"
    [hashbrown_map_unchecked_safe]=""
    [hashbrown_table_disjoint]="disjoint_unchecked_mut"
    [downcast_unchecked_ref]="downcast_unchecked"
    [allocator_api2_unsafe]="allocator_impl allocator_methods vec_from_raw_parts"
    [slab_unchecked]="disjoint_unchecked_mut"
    [slab_unchecked_safe]=""
    [slotmap_unchecked]="disjoint_unchecked_mut"
    [slotmap_unchecked_safe]=""
    [psm_unsafe]="psm_unsafe"
    [arrayvec_unchecked]="arrayvec_unchecked"
    [arrayvec_unchecked_safe]=""
    [signal_hook_unsafe]="signal_hook_unsafe"
    [socket2_unsafe]="socket2_unsafe"
    [bytemuck_unsafe_impl]="bytemuck_unsafe_impl"
    [zerovec_unchecked]="zerovec_unchecked"
    [log_racy]="log_racy"
    [yoke_replace_cart]="yoke_replace_cart"
    [http_unchecked]="http_unchecked"
    [time_tz_unchecked]="time_tz_unchecked"
    [rustix_unsafe]="rustix_unsafe"
    [typed_arena_unchecked]="typed_arena_unchecked"
    # contracts/std.toml entries with no Rust checker
    [unchecked_cast]="unchecked_cast"
    [unchecked_cast_safe]=""
    [unchecked_cast_signed]="unchecked_cast"
    [unchecked_cast_signed_safe]=""
    [unchecked_cast_from]="unchecked_cast"
    [unchecked_cast_from_safe]=""
    # flow-sensitive checkers
    [flow_ownership]="ownership_double_free"
    [flow_ownership_leak]="ownership_leak"
    [ownership_through_struct]="ownership_leak"
    [aliased_ptr_double_free]="ownership_double_free"
    [alloc_double_free]="ownership_double_free"
    [raw_realloc_uaf]="ownership_double_free"
    [ptr_read_double_free]="ownership_double_free"
    [manually_drop_double_free]="ownership_double_free"
    [maybeuninit_double_free]="ownership_double_free"
    [cstring_double_free]="ownership_double_free"
    [summary_double_free]="ownership_double_free"
    [precond_propagation]="precond_violation"
    [cast_away_const]="cast_away_const"
    [transmute_lifetime]="transmute_lifetime"
    [layout_unchecked_safe]=""
    [field_owned_double_free]="ownership_double_free"
    [alloc_size_overflow]="alloc_size_overflow"
    # hello and no_findings_safe_code are negative tests — must produce zero findings
    [hello]=""
    [no_findings_safe_code]=""
    # user items named like std APIs (Mailbox, fn from_raw, mod rc, ...)
    [lookalike_names]=""
    # One negative twin per checker module (`<module>_safe`, enforced below):
    # safe use of the same API, which must produce no finding at all.
    [alloc_size_overflow_safe]=""
    [allocator_impl_safe]=""
    [allocator_methods_safe]=""
    [arc_from_raw_safe]=""
    [arc_get_mut_unchecked_safe]=""
    [arc_strong_count_safe]=""
    [arch_intrinsic_safe]=""
    [ascii_unchecked_safe]=""
    [assume_init_safe]=""
    [atomic_from_ptr_safe]=""
    [atomic_ptr_arith_safe]=""
    [binary_heap_unsafe_safe]=""
    [bitvec_unchecked_safe]=""
    [borrowed_cursor_advance_safe]=""
    [box_from_raw_safe]=""
    [btree_cursor_unchecked_safe]=""
    [bytemuck_unsafe_impl_safe]=""
    [bytes_buf_safe]=""
    [cast_away_const_safe]=""
    [clone_to_uninit_call_safe]=""
    [clone_to_uninit_impl_safe]=""
    [crossbeam_epoch_safe]=""
    [cstr_from_bytes_unchecked_safe]=""
    [cstr_from_ptr_safe]=""
    [cstring_as_ptr_safe]=""
    [cstring_from_raw_safe]=""
    [cstring_from_vec_unchecked_safe]=""
    [ctlz_nonzero_safe]=""
    # writes san does not see as assignments: nothing known before one holds after it
    [stale_value_facts]="char_from_u32_unchecked ctlz_nonzero nonzero_new_unchecked raw_fd unchecked_cast"
    [downcast_unchecked_safe]=""
    [env_set_var_safe]=""
    [epoch_guard_safe]=""
    [fast_float_arith_safe]=""
    [float_to_int_unchecked_safe]=""
    [foreign_fn_safe]=""
    [from_bytes_unchecked_safe]=""
    [global_alloc_impl_safe]=""
    [hint_assert_unchecked_safe]=""
    [http_unchecked_safe]=""
    [inline_asm_safe]=""
    [into_raw_safe]=""
    [layout_for_value_raw_safe]=""
    [lock_api_unsafe_safe]=""
    [lock_state_safe]=""
    [log_racy_safe]=""
    [manually_drop_safe]=""
    [mem_forget_safe]=""
    [mem_size_of_val_raw_safe]=""
    [mem_transmute_copy_safe]=""
    [mem_transmute_safe]=""
    [mem_uninitialized_safe]=""
    [mem_zeroed_generic_safe]=""
    [memmap_unsafe_safe]=""
    [missing_send_sync_bounds_safe]=""
    [mutex_assume_poisoned_safe]=""
    [naked_fn_safe]=""
    [nalgebra_unchecked_safe]=""
    [nix_fork_safe]=""
    [nix_mman_safe]=""
    [nonnull_deref_safe]=""
    [nonnull_new_unchecked_safe]=""
    [osstr_encoded_bytes_safe]=""
    [ownership_safe]=""
    [parking_lot_core_park_safe]=""
    [pin_new_unchecked_safe]=""
    [pre_exec_safe]=""
    [precond_propagation_safe]=""
    [psm_unsafe_safe]=""
    [ptr_arith_safe]=""
    [ptr_as_ref_safe]=""
    [ptr_as_ref_unchecked_safe]=""
    [ptr_copy_safe]=""
    [ptr_drop_in_place_safe]=""
    [ptr_from_raw_parts_safe]=""
    [ptr_provenance_safe]=""
    [ptr_read_safe]=""
    [ptr_swap_safe]=""
    [ptr_write_safe]=""
    [raw_allocator_safe]=""
    [raw_fd_safe]=""
    [raw_ptr_deref_safe]=""
    [refcell_unsafe_safe]=""
    [rkyv_unchecked_safe]=""
    [rustix_unsafe_safe]=""
    [signal_hook_unsafe_safe]=""
    [simd_unchecked_safe]=""
    [slice_align_to_safe]=""
    [slice_chunks_unchecked_safe]=""
    [slice_from_raw_parts_safe]=""
    [slice_get_unchecked_safe]=""
    [slice_swap_unchecked_safe]=""
    [socket2_unsafe_safe]=""
    [split_at_unchecked_safe]=""
    [static_mut_safe]=""
    [step_unchecked_safe]=""
    [str_from_utf8_unchecked_safe]=""
    [str_mutation_safe]=""
    [string_from_raw_parts_safe]=""
    [target_feature_call_safe]=""
    [thread_spawn_unchecked_safe]=""
    [time_tz_unchecked_safe]=""
    [transmute_lifetime_safe]=""
    [triomphe_unchecked_safe]=""
    [trusted_len_impl_safe]=""
    [trusted_step_impl_safe]=""
    [typed_arena_unchecked_safe]=""
    [uaf_safe]=""
    [unchecked_int_arith_safe]=""
    [union_field_safe]=""
    [unreachable_unchecked_safe]=""
    [unsafe_fn_call_safe]=""
    [unsafe_fn_ptr_safe]=""
    [unsafe_pinned_safe]=""
    [unsafecell_access_safe]=""
    [unsafecell_get_safe]=""
    [unwrap_unchecked_safe]=""
    [va_list_safe]=""
    [vec_from_raw_parts_safe]=""
    [volatile_intrinsics_safe]=""
    [waker_from_raw_safe]=""
    [yoke_replace_cart_safe]=""
    [zerocopy_unchecked_safe]=""
    [zerovec_unchecked_safe]=""
)

# Negative fixtures that currently raise known false positives, mapped to the
# exact findings they are allowed to report, as rule@file:line (space-separated).
# They still have to build. While every listed finding is still reported they
# show XFAIL and do not fail the run. Any finding not listed (another rule, or
# the same rule on another line) is a FAIL; a listed finding that is no longer
# reported is an XPASS, which also fails the run so the entry gets updated.
# Keys must be negative fixtures (EXPECTED=""); anything else is a FAIL.
# Give each entry a comment saying why the checker cannot yet stay quiet.
declare -A KNOWN_FP=(
    # -5..=-1, as a guard and as a match arm: bounds below zero are not kept
    [nonzero_signed_guards_safe]="nonzero_new_unchecked@src/main.rs:198 nonzero_new_unchecked@src/main.rs:202"
    # The convention-matched heapless set_len has no resolved standard Vec accessor.
    [heapless_unchecked_safe]="vec_set_len@src/main.rs:18"
    # unsafe_fn_call backstop on Shared::as_ref: crossbeam_epoch proves the guard is pinned, not that the pointer is valid, so it does not silence the backstop
    [epoch_guard_safe]="unsafe_fn_call@src/main.rs:11"
    # from_u8_unchecked(b'A'): the checker reads bounds of locals only, not constant operands
    [ascii_unchecked_safe]="ascii_unchecked@src/main.rs:14"
    # *const from a &mut, cast back to *mut and written: provenance is mutable, but the cast is still flagged (and the write as a raw deref)
    [cast_away_const_safe]="cast_away_const@src/main.rs:11 raw_ptr_deref@src/main.rs:11"
    # downcast_unchecked under `if b.is::<u32>()`: the type check is not tracked
    [downcast_unchecked_safe]="downcast_unchecked@src/main.rs:15"
    # set_var at the start of a single-threaded main: flagged unconditionally
    [env_set_var_safe]="env_set_var@src/main.rs:9"
    # fadd_fast(1.0, 2.0): finite constant operands are not recognised
    [fast_float_arith_safe]="fast_float_arith@src/main.rs:13"
    # to_int_unchecked under an is_finite + range guard: no float range tracking
    [float_to_int_unchecked_safe]="float_to_int_unchecked@src/main.rs:10"
    # alloc with a paired, null-checked dealloc: raw_allocator flags every alloc
    [ownership_safe]="raw_allocator@src/main.rs:14"
    # from_bytes_unchecked on bytes just produced by to_bytes_native_endian: round trip not tracked
    [from_bytes_unchecked_safe]="from_bytes_unchecked@src/main.rs:12"
    # GlobalAlloc impl that only forwards to System: the impl and the forwarded System calls are flagged
    [global_alloc_impl_safe]="global_alloc_impl@src/main.rs:11 raw_allocator@src/main.rs:14 raw_allocator@src/main.rs:17"
    # assert_unchecked(x > 0) inside `if x > 0`: the restated condition is not matched to the guard; nor is assert_unchecked(flag) inside `if flag`: a bool switched on gets no non-zero fact
    [hint_assert_unchecked_safe]="hint_assert_unchecked@src/main.rs:11 hint_assert_unchecked@src/main.rs:20"
    # asm!("nop") with no operands: every asm! is flagged
    [inline_asm_safe]="inline_asm@src/main.rs:11"
    # for_value_raw on a pointer made from a live slice: flagged unconditionally
    [layout_for_value_raw_safe]="layout_for_value_raw@src/main.rs:14"
    # mem::forget of a guard right before the paired force_unlock: mem_forget flags every forget; the unsafe_fn_call backstop stays because lock_api_unsafe accepts any forgotten guard, not one of this lock
    [lock_api_unsafe_safe]="mem_forget@src/main.rs:18 unsafe_fn_call@src/main.rs:19"
    # mem::forget of the write guard before force_unlock_write: mem_forget flags every forget; the unsafe_fn_call backstop stays because lock_state accepts any forgotten guard, not one of this lock
    [lock_state_safe]="mem_forget@src/main.rs:8 unsafe_fn_call@src/main.rs:9"
    # single ManuallyDrop::drop with no later use: flagged unconditionally
    [manually_drop_safe]="manually_drop@src/main.rs:15"
    # size_of_val_raw on a pointer from a live array: flagged, and by two rules for the same call
    [mem_size_of_val_raw_safe]="layout_for_value_raw@src/main.rs:23 mem_size_of_val_raw@src/main.rs:23"
    # transmute_copy::<u64, f64>: same-size plain types are not exempted
    [mem_transmute_copy_safe]="mem_transmute_copy@src/main.rs:9"
    # transmute::<u32, f32>: same-size plain types are not exempted
    [mem_transmute_safe]="mem_transmute@src/main.rs:10"
    # assume_init in a map closure after every element was written in a loop: not tracked through the loop and closure
    [mem_uninitialized_safe]="assume_init@src/lib.rs:19"
    # mem::zeroed for usize, a repr(C) integer struct and Option<&T>: the specific rule stays quiet, but the unsafe_fn_call backstop re-flags them (no coverage signal for type-based decisions)
    [mem_zeroed_generic_safe]="unsafe_fn_call@src/lib.rs:17 unsafe_fn_call@src/lib.rs:27 unsafe_fn_call@src/lib.rs:31"
    # as_mut/as_ref on a NonNull made from a live &mut: flagged unconditionally
    [nonnull_deref_safe]="nonnull_deref@src/main.rs:9 nonnull_deref@src/main.rs:11"
    # from_encoded_bytes_unchecked on as_encoded_bytes of an OsStr: round trip not tracked
    [osstr_encoded_bytes_safe]="osstr_encoded_bytes@src/main.rs:10"
    # private helpers with an unguarded unchecked call, only ever called with proven arguments: the call inside the helper is flagged (no interprocedural precondition reasoning)
    [precond_propagation_safe]="nonzero_new_unchecked@src/main.rs:7 slice_get_unchecked@src/main.rs:11"
    # wrapping_add/wrapping_sub (safe fns) are flagged by design; add(i) under i < len and the read after it are not proven
    [ptr_arith_safe]="ptr_arith@src/main.rs:6 ptr_arith@src/main.rs:12 ptr_read@src/main.rs:13"
    # as_ref/as_mut on pointers just created from live references: flagged unconditionally
    [ptr_as_ref_safe]="ptr_as_ref@src/main.rs:8 ptr_as_ref@src/main.rs:11"
    # as_ref / as_ref_unchecked on a pointer just created from a reference: flagged unconditionally
    [ptr_as_ref_unchecked_safe]="ptr_as_ref@src/main.rs:7 ptr_as_ref_unchecked@src/main.rs:8"
    # copy_nonoverlapping between two distinct arrays with the source length: not proven
    [ptr_copy_safe]="ptr_copy@src/main.rs:14"
    # ptr::from_raw_parts (a safe fn) re-joining a live fat pointer's own parts: flagged by design
    [ptr_from_raw_parts_safe]="ptr_from_raw_parts@src/main.rs:24"
    # ptr::read(&x) of a Copy local: flagged unconditionally
    [ptr_read_safe]="ptr_read@src/main.rs:13"
    # ptr::swap of two distinct live locals: flagged unconditionally
    [ptr_swap_safe]="ptr_swap@src/main.rs:12"
    # ptr::write into MaybeUninit::as_mut_ptr (nothing to leak): flagged unconditionally
    [ptr_write_safe]="ptr_write@src/lib.rs:19"
    # File::from_raw_fd on the fd from into_raw_fd: the transfer pattern is not recognised here
    [raw_fd_safe]="raw_fd@src/main.rs:11"
    # *p right after p = &x: flagged unconditionally
    [raw_ptr_deref_safe]="raw_ptr_deref@src/main.rs:12"
    # align_to::<u16> on &[u8] (every bit pattern valid): flagged unconditionally
    [slice_align_to_safe]="slice_align_to@src/main.rs:10"
    # as_chunks_unchecked::<2> on a 4-element array: constant length not used
    [slice_chunks_unchecked_safe]="slice_chunks_unchecked@src/main.rs:9"
    # from_raw_parts(buf.as_ptr(), buf.len()) of a live slice: flagged unconditionally
    [slice_from_raw_parts_safe]="slice_from_raw_parts@src/lib.rs:10"
    # forward_unchecked(x, 1) under x < i32::MAX: guard not used
    [step_unchecked_safe]="step_unchecked@src/main.rs:9"
    # from_utf8_unchecked after from_utf8(..).is_ok(), and on str::as_bytes: validation not tracked
    [str_from_utf8_unchecked_safe]="str_from_utf8_unchecked@src/main.rs:10 str_from_utf8_unchecked@src/main.rs:17"
    # a target_feature fn calling one with the same features needs no unsafe, but unsafe_fn_call flags it
    [target_feature_call_safe]="unsafe_fn_call@src/main.rs:14"
    # &*p with p from a reference of the same lifetime: raw_ptr_deref flags the reborrow
    [transmute_lifetime_safe]="raw_ptr_deref@src/main.rs:10"
    # read through a Vec pointer fetched after the last push: ptr_read flags every read
    [uaf_safe]="ptr_read@src/main.rs:16"
    # unchecked_sub under a >= b is not proven
    [unchecked_int_arith_safe]="unchecked_int_arith@src/main.rs:10"
    # writing a different Copy field of a union (a safe operation) is flagged
    [union_field_safe]="union_field@src/main.rs:12"
    # unwrap_unchecked under is_some(): guard not tracked
    [unwrap_unchecked_safe]="unwrap_unchecked@src/main.rs:5"
    # read_volatile/write_volatile on a pointer to a live array element: flagged as ptr_read/ptr_write
    [volatile_intrinsics_safe]="ptr_write@src/main.rs:8 ptr_read@src/main.rs:9"
)

# Findings a positive fixture must report at an exact place (rule@file:line,
# space-separated), for bugs that the rule also reports elsewhere in the same
# fixture: checking the rule id alone would not notice one of them going quiet.
declare -A MUST_FIND=(
    # nonzero constants are not a proof for a non-NonZero constructor
    [bitvec_unchecked]="nonzero_new_unchecked@src/main.rs:8 nonzero_new_unchecked@src/main.rs:11 nonzero_new_unchecked@src/main.rs:14 nonzero_new_unchecked@src/main.rs:17"
    # signed operand bounds do not bound a product; a constant surrogate is a violation
    [char_from_u32_unchecked]="char_from_u32_unchecked@src/main.rs:5 char_from_u32_unchecked@src/main.rs:16"
    # a bound on another collection's len(), one from before a clear(), or a user as_slice() proves nothing about this slice
    [split_at_unchecked]="split_at_unchecked@src/main.rs:20 split_at_unchecked@src/main.rs:32 split_at_unchecked@src/main.rs:42 split_at_unchecked@src/main.rs:66"
    # contract findings: unguarded, off-by-one and wrong-type guards, provably bad constants
    [unchecked_cast]="unchecked_cast@src/main.rs:7 unchecked_cast@src/main.rs:12 unchecked_cast@src/main.rs:17 unchecked_cast@src/main.rs:22"
    [unchecked_cast_signed]="unchecked_cast@src/main.rs:7 unchecked_cast@src/main.rs:12 unchecked_cast@src/main.rs:17"
    [unchecked_cast_from]="unchecked_cast@src/main.rs:8 unchecked_cast@src/main.rs:13 unchecked_cast@src/main.rs:18"
    # partial proofs (pinned guard, live Arc data pointer) leave the backstop on
    [arc_strong_count]="unsafe_fn_call@src/main.rs:15 unsafe_fn_call@src/main.rs:27"
    [crossbeam_epoch]="unsafe_fn_call@src/main.rs:13 unsafe_fn_call@src/main.rs:17"
    [waker_from_raw]="unsafe_fn_call@src/main.rs:23"
    # a user type named NonZero* proves nothing
    [nonzero_new_unchecked]="nonzero_new_unchecked@src/main.rs:15"
    # length facts die on clear-after-len, closure capture, field borrow, user is_empty, and replacing the collection
    [slice_get_unchecked]="slice_get_unchecked@src/main.rs:25 slice_get_unchecked@src/main.rs:36 slice_get_unchecked@src/main.rs:69 slice_get_unchecked@src/main.rs:79"
    # a nonzero fact is not a bound on another argument
    [unsafe_fn_call]="unsafe_fn_call@src/main.rs:17"
    # a project's own derive is its code
    [workspace_derive]="slice_get_unchecked@src/main.rs:4"
)

pass=0
fail=0
skip=0
xfail=0

inc() { eval "$1=$(( ${!1} + 1 ))"; }

# Print up to 3 lines of $2 matching ERE $1, indented. Never fails: no match
# (or head closing the pipe early) must not abort the run under pipefail.
show() { grep -E "$1" <<<"$2" | head -3 | sed 's/^/    /' || true; }

# Compare a fixture's findings ($2, sorted, one per line) with its snapshot
# lines. Prints nothing when they match, else " +added -removed" entries.
# In --update-snapshot mode it records the findings instead.
snapshot_key() {
    if [[ $TARGET_DEPENDENT == *" $1 "* ]]; then echo "$1@$HOST"; else echo "$1"; fi
}

snapshot_diff() {
    local name="$1" actual="$2" expected key
    key=$(snapshot_key "$name")
    if $UPDATE_SNAPSHOT; then
        if [[ -n $actual ]]; then
            sed "s/^/$key /" <<<"$actual" >>"$SNAPSHOT_NEW"
        elif [[ $key != "$name" ]]; then
            echo "$key (none)" >>"$SNAPSHOT_NEW"
        fi
        return 0
    fi
    if [[ $key != "$name" ]] && ! awk -v n="$key" '$1 == n { f = 1 } END { exit !f }' "$SNAPSHOT" 2>/dev/null; then
        echo "  NOTE  $name  (no snapshot lines for $HOST; findings not compared)" >&2
        return 0 # not recorded for this platform
    fi
    expected=$(awk -v n="$key" '$1 == n && $2 != "(none)" { print substr($0, length($1) + 2) }' "$SNAPSHOT" 2>/dev/null || true)
    [[ $actual == "$expected" ]] && return 0
    local f
    while IFS= read -r f; do [[ -n $f ]] && printf ' +%s' "$f"; done \
        < <(LC_ALL=C comm -13 <(printf '%s\n' "$expected" | sed '/^$/d') <(printf '%s\n' "$actual" | sed '/^$/d'))
    while IFS= read -r f; do [[ -n $f ]] && printf ' -%s' "$f"; done \
        < <(LC_ALL=C comm -23 <(printf '%s\n' "$expected" | sed '/^$/d') <(printf '%s\n' "$actual" | sed '/^$/d'))
    return 0
}

# Read ANSI-stripped build output and print the rule/location, severity and
# message of each finding. A new diagnostic header ends any pending finding
# so a finding without a location cannot borrow a later diagnostic's location.
san_findings() {
    local line rule="" severity="" message=""
    local loc_re='^[[:space:]]*-->[[:space:]]+([^[:space:]]+):[0-9]+$'
    local span_re='^(warning|error)(\[[^]]*\])?: \[san::([^]]+)\] (.*)$'
    local direct_re='^(warning|error)\[san::([^]]+)\]: (.*)$'
    local header_re='^(warning|error|note|help)(\[[^]]*\])?:'
    while IFS= read -r line; do
        if [[ $line =~ $header_re ]]; then
            [[ -n $rule ]] && printf '%s@no-location %s %s\n' "$rule" "$severity" "$message"
            rule=""
        fi
        if [[ $line =~ $span_re ]]; then
            severity="${BASH_REMATCH[1]}" rule="${BASH_REMATCH[3]}" message="${BASH_REMATCH[4]}"
        elif [[ $line =~ $direct_re ]]; then
            severity="${BASH_REMATCH[1]}" rule="${BASH_REMATCH[2]}" message="${BASH_REMATCH[3]}"
        elif [[ $line == *"[san::"* ]]; then
            printf 'unparsed@no-location %s\n' "$line"
        elif [[ -n $rule && $line =~ $loc_re ]]; then
            printf '%s@%s %s %s\n' "$rule" "${BASH_REMATCH[1]}" "$severity" "$message"
            rule=""
        fi
    done
    [[ -n $rule ]] && printf '%s@no-location %s %s\n' "$rule" "$severity" "$message"
    return 0
}

run_fixture() {
    local name="$1"
    local dir="$FIXTURES_DIR/$name"
    local expected="${EXPECTED[$name]-UNKNOWN}"

    if [[ "$expected" == "UNKNOWN" ]]; then
        echo "  SKIP  $name  (no entry in EXPECTED map)"
        inc skip
        return
    fi

    # Clean target to force a fresh analysis (cargo caches compiled output).
    cargo clean --manifest-path "$dir/Cargo.toml" -q 2>/dev/null || true

    local output status=0
    # Include san's severity in the message even when rustc reports a warning.
    output=$(SAN_SNAPSHOT_DIAGNOSTICS=1 RUSTC_WORKSPACE_WRAPPER="$DRIVER" \
        cargo build --manifest-path "$dir/Cargo.toml" 2>&1) || status=$?
    # CI sets CARGO_TERM_COLOR=always; strip the colour codes before matching.
    # LC_ALL=C: the escape byte must match as a byte whatever the locale.
    output=$(LC_ALL=C sed $'s/\x1b\\[[0-9;]*m//g' <<<"$output")

    local findings snap
    findings=$(san_findings <<<"$output" | LC_ALL=C sort)
    snap=$(snapshot_diff "$name" "$findings")

    if [[ -z "$expected" ]]; then
        # Fixture is expected to produce zero san findings. "No findings" only
        # counts if the build succeeded: a driver crash, ICE or compile error
        # also produces no [san:: lines and must not read as a pass.
        if [[ $status -ne 0 ]]; then
            echo "  FAIL  $name  (build failed with exit $status; no analysis to trust)"
            show "^(error|thread .* panicked)" "$output"
            inc fail
            return
        fi
        local known=" ${KNOWN_FP[$name]-} " found f unknown="" fixed=""
        found=" $(cut -d ' ' -f 1 <<<"$findings" | sort -u | tr '\n' ' ') "
        for f in $found; do [[ $known == *" $f "* ]] || unknown+=" $f"; done
        for f in $known; do [[ $found == *" $f "* ]] || fixed+=" $f"; done
        if [[ -n $unknown ]]; then
            echo "  FAIL  $name  (unexpected san finding:$unknown)"
            show "\[san::" "$output"
            inc fail
        elif [[ -n $fixed ]]; then
            echo "  XPASS $name  (no longer reports:$fixed; update KNOWN_FP)"
            inc fail
        elif [[ -n $snap ]]; then
            echo "  FAIL  $name  (findings differ from fixtures/findings.snap:$snap)"
            inc fail
        elif [[ -n ${KNOWN_FP[$name]-} ]]; then
            echo "  XFAIL $name  (known false positive: ${KNOWN_FP[$name]})"
            inc xfail
        else
            echo "  PASS  $name"
            inc pass
        fi
        return
    fi

    local all_ok=true
    for rule in $expected; do
        if grep -qF "[san::${rule}]" <<<"$output"; then
            : # found
        else
            echo "  FAIL  $name  (missing [san::${rule}])"
            all_ok=false
        fi
    done
    if [[ -n ${MUST_FIND[$name]-} ]]; then
        local found f missing=""
        found=" $(cut -d ' ' -f 1 <<<"$findings" | sort -u | tr '\n' ' ') "
        for f in ${MUST_FIND[$name]}; do [[ $found == *" $f "* ]] || missing+=" $f"; done
        if [[ -n $missing ]]; then
            echo "  FAIL  $name  (missing san finding:$missing)"
            all_ok=false
        fi
    fi
    if [[ -n $snap ]]; then
        echo "  FAIL  $name  (findings differ from fixtures/findings.snap:$snap)"
        all_ok=false
    fi

    if $all_ok; then
        echo "  PASS  $name"
        inc pass
    else
        inc fail
    fi
}

# Build san-driver first.
echo "Building san-driver..."
cargo build --manifest-path "$REPO/Cargo.toml" -q

echo ""
echo "Running fixture tests..."

# Every checker module needs a negative twin fixture named `<module>_safe`.
for src in "$REPO"/crates/san/src/checkers/*.rs "$REPO"/crates/san/src/checkers/flow/*.rs; do
    module="$(basename "$src" .rs)"
    [[ $module == mod ]] && continue
    if [[ ! -d "$FIXTURES_DIR/${module}_safe" ]]; then
        echo "  FAIL  ${module}_safe  (checker \`$module\` has no negative fixture)"
        inc fail
    fi
done

# KNOWN_FP only makes sense for negative fixtures (EXPECTED=""). On a positive
# fixture, or a name with no EXPECTED row, the entry would be silently ignored,
# so reject it whichever fixtures were selected.
for name in "${!KNOWN_FP[@]}"; do
    if [[ "${EXPECTED[$name]-UNKNOWN}" != "" ]]; then
        echo "  FAIL  $name  (KNOWN_FP entry, but not a negative fixture; remove it)"
        inc fail
    fi
done

# MUST_FIND pins findings of a positive fixture; on a negative or unknown one
# it would be silently ignored.
for name in "${!MUST_FIND[@]}"; do
    case "${EXPECTED[$name]-UNKNOWN}" in
        ""|UNKNOWN)
            echo "  FAIL  $name  (MUST_FIND entry, but not a positive fixture; remove it)"
            inc fail
            ;;
    esac
done

if [[ $# -gt 0 ]]; then
    ran=("$@")
else
    ran=()
    for dir in "$FIXTURES_DIR"/*/; do
        ran+=("$(basename "$dir")")
    done
fi
for name in "${ran[@]}"; do
    run_fixture "$name"
done

# SAN_UNRESOLVED (`cargo san --unresolved`) notes the calls whose unchecked
# contract preconditions no finding names. Built without `cargo clean` between
# the two settings, so this also checks that toggling it re-runs the analysis.
# Arguments after the count go to `cargo build`.
check_unresolved() {
    local name="$1" want="$2" manifest="$FIXTURES_DIR/$1/Cargo.toml" off on
    shift 2
    local label="$name${*:+ $*} (unresolved obligations)"
    cargo clean --manifest-path "$manifest" -q 2>/dev/null || true
    if off=$(RUSTC_WORKSPACE_WRAPPER="$DRIVER" cargo build --manifest-path "$manifest" "$@" 2>&1) &&
        on=$(SAN_UNRESOLVED=1 RUSTC_WORKSPACE_WRAPPER="$DRIVER" cargo build --manifest-path "$manifest" "$@" 2>&1) &&
        ! grep -q "unresolved" <<<"$off" &&
        [[ $(grep -c "\] unresolved: " <<<"$on") -eq $want ]]; then
        echo "  PASS  $label"
        inc pass
    else
        echo "  FAIL  $label  (expected $want unresolved notes, and none without SAN_UNRESOLVED)"
        inc fail
    fi
}

# A release build, or one with other RUSTFLAGS, must report the findings
# recorded for the plain debug build. Arguments after the label go to
# `cargo build`.
check_same_findings() {
    local name="$1" label="$2" output status=0 findings snap
    shift 2
    local manifest="$FIXTURES_DIR/$name/Cargo.toml"
    cargo clean --manifest-path "$manifest" -q 2>/dev/null || true
    output=$(SAN_SNAPSHOT_DIAGNOSTICS=1 RUSTC_WORKSPACE_WRAPPER="$DRIVER" \
        cargo build --manifest-path "$manifest" "$@" 2>&1) || status=$?
    output=$(LC_ALL=C sed $'s/\x1b\\[[0-9;]*m//g' <<<"$output")
    findings=$(san_findings <<<"$output" | LC_ALL=C sort)
    snap=$(snapshot_diff "$name" "$findings")
    if [[ $status -eq 0 && -z $snap ]]; then
        echo "  PASS  $name $label (findings)"
        inc pass
    else
        echo "  FAIL  $name $label  (exit $status; findings differ from fixtures/findings.snap:$snap)"
        inc fail
    fi
}

# Only the proven calls are listed, also in the positive fixtures, whose other
# calls have findings that name the precondition. In contract_shared_site the
# finding at the first listed position is for another contract.
for name in "${ran[@]}"; do
    case "$name" in
        vec_set_len_safe) check_unresolved "$name" 3 ;;
        contract_shared_site) check_unresolved "$name" 1 ;;
        vec_set_len)
            check_unresolved "$name" 2
            check_unresolved "$name" 2 --release
            # Comparing only: --update-snapshot records the debug build.
            if ! $UPDATE_SNAPSHOT; then check_same_findings "$name" --release --release; fi
            ;;
        # Lost in release with only MIR inlining off: the other passes of
        # optimized profiles rewrite these operations.
        field_owned_double_free | mem_transmute)
            # MIR passes turned on by name are turned off again. Set the flags
            # in the form Cargo gives precedence to.
            if [[ $name == field_owned_double_free ]] && ! $UPDATE_SNAPSHOT; then
                CARGO_ENCODED_RUSTFLAGS="-Zmir-enable-passes=+Inline" \
                    check_same_findings "$name" "-Zmir-enable-passes=+Inline"
            fi
            if ! $UPDATE_SNAPSHOT; then check_same_findings "$name" --release --release; fi
            ;;
    esac
done

if $UPDATE_SNAPSHOT; then
    # Keep the lines of fixtures that did not run and still exist; replace
    # the lines of those that ran.
    {
        if [[ -f $SNAPSHOT ]]; then
            keys=" ${ran[*]} "
            for name in "${ran[@]}"; do keys+="$(snapshot_key "$name") "; done
            awk -v ran="$keys" 'index(ran, " " $1 " ") == 0 { print }' "$SNAPSHOT" |
                while IFS= read -r line; do
                    fx=${line%% *}
                    if [[ -d $FIXTURES_DIR/${fx%@*} ]]; then printf '%s\n' "$line"; fi
                done
        fi
        cat "$SNAPSHOT_NEW"
    } | LC_ALL=C sort >"$SNAPSHOT.tmp"
    mv "$SNAPSHOT.tmp" "$SNAPSHOT"
    echo ""
    echo "Updated $SNAPSHOT"
elif [[ ! -f $SNAPSHOT ]]; then
    echo "  FAIL  (no $SNAPSHOT; run ./test.sh --update-snapshot)"
    inc fail
else
    # A snapshot line whose fixture is gone would never be compared again.
    while read -r fx; do
        echo "  FAIL  $fx  (in fixtures/findings.snap but no such fixture; run ./test.sh --update-snapshot)"
        inc fail
    done < <(awk '{ print $1 }' "$SNAPSHOT" | sort -u | while read -r fx; do
        [[ -d $FIXTURES_DIR/${fx%@*} ]] || echo "$fx"
    done)
fi

echo ""
echo "Results: $pass passed, $fail failed, $xfail xfail (known false positives), $skip skipped"
[[ $fail -eq 0 ]]
