# san on real code: false alarms and bug-finding (2026-12-10)

This evaluation runs `cargo san` on real published crates to answer two questions:

1. **Does it find real bugs?** It was run on the vulnerable and fixed releases of every
   RustSec advisory that a checker cites, and on the 100 most-downloaded crates on crates.io.
2. **How often is it wrong?** 284 findings from the top-100 run were triaged and
   classified as real bug, true but harmless, or false alarm. Triage was agent-assisted with
   a single reader: an AI coding agent (Claude) read each finding in its source context; no
   second, independent review was done.

## Headline numbers

| | |
|---|---|
| Tool | san `90245ce` (main), `nightly-2026-12-09` (rustc 1.102.0-nightly 3839a756d), 137 rule ids |
| Top-100 crates analyzed | **100 / 100** with default features, with no san crashes or ICEs. With `--all-features`, 95 / 100; the 5 failures also fail under plain `cargo check --all-features` (mutually exclusive or unstable features, and one file missing from a package). |
| Findings (default features) | **4,091** in 68 crates (32 crates have none), from 67 of the 137 rules |
| Cost | median **0.5 s** to re-analyze one crate, vs 0.2 s for plain `cargo check`. Summed over the 100 crates: 83.5 s vs 28.7 s, about **2.9×** |
| Triaged sample | 284 findings across all 67 firing rules (stratified: 1–12 per rule) |
| Real bugs in sample | **1 known, 0 new** of 284 sampled findings: crossbeam-utils `AtomicCell`'s racy seqlock read (a data race, so UB), already documented upstream with a fix pending (§4). The sample is stratified, so this gives no tight bound on the real-bug rate across all 4,091 |
| False alarms | **≈23% of all 4,091 findings** (~930), each rule's sampled rate weighted by its finding count. The other ≈77% are true findings, all harmless apart from the one known bug. The raw sample is 227 true but harmless / 56 false alarm / 1 real bug |
| RustSec advisories cited by checkers | 54; the vulnerable release builds for 43. These are the advisories the checkers were written for, so this is an in-sample test |
| A finding lands on the advisory's code | **17** of the 43 that build (11 from the citing rule, 6 from a different rule). It is usually one finding among many from a rule that flags every use of an unsafe primitive |
| … and disappears from the advisory's site in the fixed release | **11** of those 17 (in 4 of them the same rule still fires elsewhere in the fixed release). In the other 6, the fixed code is flagged too (2), there is no fix (3), or the fixed release doesn't build (1) |
| New (unreported) real bugs found | **None** |

**In one sentence:** san is fast and robust on real code, and on the advisories its checkers
were written for it puts a finding on the buggy code in 17 of 43 that build, though usually
as one finding among many. On mainstream crates almost everything it reports is either a
correct `unsafe` operation (≈77%) or a misfire (≈23%).
About 40% of the misfires come from one rule (`arch_intrinsic` on AArch64), nearly half
together with `target_feature_call`; most of the rest come from matching APIs by name
instead of by resolved definition.

## Method

All runs used one script, [`san_eval.py`](san_eval.py) (stdlib-only Python). It downloads
each published `.crate`, extracts it outside the repo, and runs exactly what a user would
run, inside the extracted crate:

```
cargo san --message-format=json        # cargo-san shim → cargo check with RUSTC_WORKSPACE_WRAPPER=san-driver
```

Setup details:
- Each run used the pinned nightly, default features, and a fresh target directory.
- Only the crate itself is analyzed; dependencies are built by plain rustc. The exception is
  macro expansions: 8 findings sit in code that pin-project-lite's macros expand into the
  analyzed crate, and their spans point into pin-project-lite's source.
- Findings are the `[san::<rule>]` diagnostics in cargo's JSON output, keyed by their primary span.
- Platform: macOS on aarch64 (Apple silicon), 12 cores.
- Snapshots taken on 2026-12-10:
  - [advisory-db](https://github.com/rustsec/advisory-db) at `94bf588` (the script pins this
    commit; override with `SAN_ADVISORY_DB_REV`)
  - the crates.io top-100 list, by all-time downloads (`results/top100_list.json`).
- Version choices depend on crates.io as well: new releases and yanks can change which
  versions a rerun picks, even with advisory-db pinned.
- Each `.crate` is checked against the sha256 `cksum` in the crates.io index before it is
  extracted. After the run, all 195 cached crates used here were downloaded again, checked
  against the index and compared file by file with the analyzed sources: all identical.
- Dependency versions were not pinned at run time: a crate without a `Cargo.lock` (e.g.
  smallvec 0.6.9) resolved its dependencies on 2026-12-10. The `Cargo.lock` cargo actually
  used for each of the 195 crate versions is saved in
  [`results/lockfiles.tar.gz`](results/lockfiles.tar.gz); `SAN_LOCKED=1` replays them with
  `--locked`.

When a build failed, the same crate was rebuilt with plain `cargo check`. That separates
"the crate doesn't build on this nightly" from "san broke the build"; every failure was the
former.

1. **RustSec.** The script collected every `RUSTSEC-YYYY-NNNN` id in a checker source file
   and mapped it to that file's rule ids: 54 advisories and 61 rule/advisory pairs.
   - Versions compared: the last vulnerable release (yanked releases included) against the
     first patched release, both chosen from the advisory's `patched` / `unaffected` ranges.
   - Features: default features first. If the citing rule stayed silent, `--all-features`
     was tried too.
   - Every hit was then checked by hand against the advisory text, to tell "fires on the
     advisory's code" apart from "fires somewhere in the crate".
2. **Top 100 crates.** Each crate's latest stable version was analyzed (3 crates in
   parallel). For timing, the crate was cleaned and re-checked twice, once with san and once
   with plain rustc. Only one timing rerun ran at a time, but other crates kept building in
   parallel and the RustSec scan was running on the same machine, so treat the timings as
   rough; e.g. one empty crate shows 4.9 s.
3. **Triage.** The sample was stratified by rule and spread across crates by round-robin
   (seed `20261210`):
   - rules with ≤4 findings: all of them;
   - rules with >100 findings: 12 each;
   - all other rules: 4 each.

   One reader (an AI coding agent, Claude) read each finding in its source context, with the
   surrounding function opened when needed, and classified it as:
   - **real bug**: the code can actually exhibit UB or unsoundness, whether or not the
     problem is already known.
   - **true but harmless**: the flagged `unsafe` operation is really there and the message
     describes it correctly, but the code upholds the precondition (whether or not a
     `SAFETY` comment says so; that was not recorded).
   - **false alarm**: the message is wrong about the code. Typical causes:
     - wrong API (name collision);
     - a hazard that cannot occur (e.g. NEON on AArch64, a `Vec` that is `Unpin`, a union of
       plain integers);
     - a claimed violation that isn't there;
     - flagging safe code.

   Each verdict has a one-line reason in [`results/triage.csv`](results/triage.csv).

## 1. RustSec advisories cited by the checkers

Full per-advisory outcomes are in [`results/rustsec_verdicts.csv`](results/rustsec_verdicts.csv);
the raw run is in [`results/rustsec.csv`](results/rustsec.csv) and
[`results/rustsec_findings.csv`](results/rustsec_findings.csv).

| Outcome | Advisories |
|---|---:|
| Citing rule fires on the advisory's code, quiet on the fixed release | 3 (once_cell 2019-0017, elf_rs 2022-0079, rustdx 2026-0123) |
| … fires on the advisory's code; that site is gone in the fixed release, but the rule still fires elsewhere | 2 (fast-able 2025-0063; fruity 2021-0123, `--all-features` only) |
| … fires on the advisory's code and *also* on the fixed code | 2 (orx-pinned-vec 2025-0106, thin-vec 2026-0103) |
| … fires on the advisory's code; fixed release doesn't build / no fix exists | 1 / 3 (iced-x86 2021-0068; abomonation 2021-0120, shaman 2025-0113, auto_vec 2026-0133) |
| Citing rule silent or unrelated, but **another rule** flags the advisory's code, and that site is gone in the fixed release | 6 (futures-task and lock_api still have findings of that rule elsewhere in the fixed release) |
| Citing rule fires, but not on the bug (no difference between vulnerable and fixed) | 2 (generic-array 2020-0146, secp256k1 2022-0070) |
| Miss: nothing points at the bug | 24 |
| Vulnerable release does not build on nightly-2026-12-09 | 11 |

The six "another rule" cases:

| Advisory | Cited rule | Rule that actually flags the bug |
|---|---|---|
| smallvec RUSTSEC-2019-0009 / -0012 (`grow()` double free) | `crossbeam_epoch`, `inline_asm`, `smallvec_unchecked` | `use_after_free` at `lib.rs:668` |
| futures-task 2020-0061 (`noop_waker_ref` returns `&'static` into a thread-local `UnsafeCell`) | `waker_from_raw` | `unsafecell_get` + `raw_ptr_deref` at `noop_waker.rs:54` |
| lock_api 2020-0070 (missing bounds on guard `Send`/`Sync` impls) | `lock_api_unsafe` | `missing_send_sync_bounds` at `rwlock.rs:878, 1054` |
| columnar 2021-0087 / mz-avro 2021-0138 (`set_len` then hand the uninitialized buffer to `Read`) | `target_feature_call` | `vec_set_len` |

What this says:

- **This is an in-sample test.** These are the advisories the checkers were written for and
  cite, so 17 of 43 is an optimistic figure for recall on bugs san has not seen.
- **Recall comes from the inventory rules, not the specialised ones.** All 17 detections
  come from broad rules that flag every use of an unsafe primitive (`slice_get_unchecked`,
  `ptr_arith`, `vec_set_len`, `unreachable_unchecked`, `mem_transmute`, `ptr_drop_in_place`,
  `cstr_from_ptr`, `unsafecell_get`), plus `use_after_free` and `missing_send_sync_bounds`.
  None comes from a crate-specific checker (`smallvec_unchecked`, `lock_api_unsafe`,
  `rkyv_unchecked`, `http_unchecked`, `heapless_unchecked`, `memmap_unsafe`, …). Those were
  silent on the crates they were written for.
- **A hit is rarely a discriminating signal.** The advisory's line is usually one finding
  among many: 1 of 69 `slice_get_unchecked` findings in iced-x86, and 1 of 3 in fast-able.
  In orx-pinned-vec and thin-vec the fixed code is flagged exactly like the buggy code. A
  user would see these bugs only by reviewing every finding of that rule.
- **Some citations do not match the advisory's bug class.** This was not judged
  systematically (there is no column for it), but examples from `rustsec.csv` are:
  - `inline_asm` → a smallvec `grow()` double free;
  - `target_feature_call` → two `set_len` bugs;
  - `cstr_from_bytes_unchecked` → an axum request-size DoS;
  - `vec_from_raw_parts` → an OpenSSL C buffer overflow;
  - `global_alloc_impl` → a JSON stack overflow.

## 2. Top 100 crates on crates.io

Per-crate results are in [`results/top100_crates.csv`](results/top100_crates.csv) (status,
findings per rule, timings) and every finding is in
[`results/top100_findings.csv`](results/top100_findings.csv).

**Build and analysis.**
- Default features: all 100 build and are analyzed, with no driver panics.
- `--all-features` ([`results/top100_allfeatures.csv`](results/top100_allfeatures.csv)):
  95 / 100. log, parking_lot, miniz_oxide, hyper and url fail under plain `cargo check` as
  well. The first compiler error, recorded in the CSV:
  - log and parking_lot have mutually exclusive features (`max_level_*`;
    `send_guard` + `deadlock_detection`);
  - miniz_oxide's feature combination does not compile (unresolved import);
  - hyper's `tracing` feature needs `--cfg hyper_unstable_tracing`;
  - url's `debugger_visualizer` feature needs a `.natvis` file that is not in the package.

**Run time.** Per crate, from a clean target directory:

| Measure | Median | Max | Sum over 100 crates |
|---|---:|---:|---:|
| `cargo san` incl. dependency builds | 0.9 s | 15.6 s (rustls) | 148 s |
| Analysis-only rerun of the crate | 0.5 s | — | 83.5 s |
| Plain `cargo check` rerun of the crate | 0.2 s | — | 28.7 s |

**Where the findings are** (default features):

| Crate | Findings | Main rules |
|---|---:|---|
| memchr | 503 | unsafe_fn_call 227, ptr_arith 145, arch_intrinsic 60 |
| hashbrown | 349 | unsafe_fn_call 221, arch_intrinsic 19, target_feature_call 19 |
| aho-corasick | 278 | unsafe_fn_call 161, ptr_arith 47 |
| lock_api | 240 | unsafe_fn_call 72, manually_drop 33, unsafecell_get 32 |
| sha2 | 213 | arch_intrinsic 203 |
| time | 198 | nonzero_new_unchecked 61, precond_violation 37 |
| zerocopy | 190 | unsafe_fn_call 99, nonzero_new_unchecked 25 |
| futures-util | 189 | raw_ptr_deref 65, unsafecell_get 36 |
| bytes | 172 | unsafe_fn_call 60, raw_ptr_deref 26 |

**Volume notes.**
- With `--all-features` the count grows to 15,060. 8,731 of those are `unsafe_fn_call` in
  windows-sys, one per generated `impl Default { unsafe { mem::zeroed() } }` on a
  plain-data struct. tokio goes from 45 to 1,126 findings.
- 401 source locations are reported by two or more rules. Those locations carry 874
  findings (21%; 819 distinct location/rule pairs).
  The most common pairs:
  - `raw_ptr_deref` + `unsafecell_get` (72 locations)
  - `arch_intrinsic` + `target_feature_call` (47)
  - `ptr_arith` + `raw_ptr_deref` (38)
  - `nonzero_new_unchecked` + `precond_violation` (36)
  - `arc_from_raw` + `triomphe_unchecked` (14)

  See [`results/breakdown.json`](results/breakdown.json).

## 3. Triage

[`results/triage.csv`](results/triage.csv) holds each finding's verdict and reason;
[`results/per_rule.csv`](results/per_rule.csv) has the counts below.

| | Sampled | Real bug | True but harmless | False alarm |
|---|---:|---:|---:|---:|
| All rules | 284 | 1 (known upstream) | 227 (80%) | 56 (20%) |
| Weighted to all 4,091 findings | | not extrapolated | ≈77% | **≈23% (~930)** |

The sample is stratified by rule, so the raw split over-represents small rules. The weighted
row applies each rule's sampled false-alarm rate to its finding count; the one real bug is a
single known site and is not extrapolated. Per-rule rates rest on
1–12 samples each, so they are coarse; treat any rule with 4 samples as ±25 points. For the
same reason, 1 real bug in 284 sampled findings gives no tight bound on the real-bug rate
across all 4,091.

The 227 "true but harmless" findings are not a precision win: they flag correct `unsafe`
code. The recorded reasons include:
- **42** sit inside an `unsafe fn` that forwards the same contract to its caller (the
  finding re-states the function's own `# Safety` section).
- **31** have the precondition discharged within a few lines in the same function: a null
  check, an `assert!`, a `checked_sub`, or a pointer taken from `Box::into_raw` two lines up.
- **11** were filed under the wrong rule id (e.g. `Pin::get_unchecked_mut` reported as
  `slice_get_unchecked`, `Pin::new_unchecked` / `NonNull::new_unchecked` as
  `nonzero_new_unchecked`, `Pin::into_inner_unchecked` as `into_raw`).

For a reviewer, 1 of 284 sampled findings points at a real problem, and that one is
already known upstream with a fix pending.

### Per-rule results

| Rule | Findings | Crates | Sampled | Real bug | True but harmless | False alarm | False-alarm rate |
|---|---:|---:|---:|---:|---:|---:|---:|
| `unsafe_fn_call` | 1297 | 39 | 12 | 1 | 10 | 1 | 8% |
| `ptr_arith` | 445 | 23 | 12 | 0 | 11 | 1 | 8% |
| `arch_intrinsic` | 372 | 5 | 12 | 0 | 0 | 12 | 100% |
| `raw_ptr_deref` | 349 | 42 | 12 | 0 | 10 | 2 | 17% |
| `nonzero_new_unchecked` | 219 | 22 | 12 | 0 | 8 | 4 | 33% |
| `unsafecell_get` | 134 | 12 | 12 | 0 | 12 | 0 | 0% |
| `ptr_read` | 132 | 24 | 12 | 0 | 12 | 0 | 0% |
| `slice_get_unchecked` | 104 | 19 | 12 | 0 | 10 | 2 | 17% |
| `ptr_copy` | 76 | 14 | 4 | 0 | 4 | 0 | 0% |
| `target_feature_call` | 68 | 5 | 4 | 0 | 0 | 4 | 100% |
| `precond_violation` | 67 | 4 | 4 | 0 | 0 | 4 | 100% |
| `slice_from_raw_parts` | 61 | 17 | 4 | 0 | 4 | 0 | 0% |
| `str_from_utf8_unchecked` | 60 | 14 | 4 | 0 | 4 | 0 | 0% |
| `mem_forget` | 58 | 13 | 4 | 0 | 1 | 3 | 75% |
| `ptr_write` | 57 | 19 | 4 | 0 | 4 | 0 | 0% |
| `pin_new_unchecked` | 39 | 8 | 4 | 0 | 3 | 1 | 25% |
| `unwrap_unchecked` | 36 | 9 | 4 | 0 | 4 | 0 | 0% |
| `manually_drop` | 36 | 4 | 4 | 0 | 4 | 0 | 0% |
| `missing_send_sync_bounds` | 34 | 15 | 4 | 0 | 0 | 4 | 100% |
| `ptr_as_ref_unchecked` | 30 | 2 | 4 | 0 | 4 | 0 | 0% |
| `nonnull_deref` | 29 | 5 | 4 | 0 | 4 | 0 | 0% |
| `mem_transmute` | 29 | 10 | 4 | 0 | 4 | 0 | 0% |
| `assume_init` | 26 | 14 | 4 | 0 | 4 | 0 | 0% |
| `unreachable_unchecked` | 26 | 8 | 4 | 0 | 4 | 0 | 0% |
| `nonnull_new_unchecked` | 23 | 5 | 4 | 0 | 4 | 0 | 0% |
| `union_field` | 23 | 2 | 4 | 0 | 2 | 2 | 50% |
| `unsafe_fn_ptr` | 21 | 6 | 4 | 0 | 4 | 0 | 0% |
| `vec_set_len` | 21 | 8 | 4 | 0 | 3 | 1 | 25% |
| `box_from_raw` | 18 | 7 | 4 | 0 | 4 | 0 | 0% |
| `ptr_drop_in_place` | 17 | 6 | 4 | 0 | 4 | 0 | 0% |
| `lock_api_unsafe` | 16 | 1 | 4 | 0 | 4 | 0 | 0% |
| `arc_from_raw` | 15 | 4 | 4 | 0 | 4 | 0 | 0% |
| `triomphe_unchecked` | 14 | 4 | 4 | 0 | 0 | 4 | 100% |
| `mem_transmute_copy` | 12 | 3 | 4 | 0 | 4 | 0 | 0% |
| `into_raw` | 11 | 8 | 4 | 0 | 4 | 0 | 0% |
| `from_bytes_unchecked` | 9 | 1 | 4 | 0 | 3 | 1 | 25% |
| `waker_from_raw` | 9 | 5 | 4 | 0 | 2 | 2 | 50% |
| `unchecked_int_arith` | 9 | 1 | 4 | 0 | 4 | 0 | 0% |
| `hint_assert_unchecked` | 9 | 1 | 4 | 0 | 4 | 0 | 0% |
| `raw_fd` | 8 | 2 | 4 | 0 | 4 | 0 | 0% |
| `raw_allocator` | 8 | 3 | 4 | 0 | 4 | 0 | 0% |
| `vec_from_raw_parts` | 7 | 2 | 4 | 0 | 4 | 0 | 0% |
| `parking_lot_core_park` | 6 | 1 | 4 | 0 | 4 | 0 | 0% |
| `alloc_size_overflow` | 5 | 1 | 4 | 0 | 4 | 0 | 0% |
| `split_at_unchecked` | 5 | 1 | 4 | 0 | 4 | 0 | 0% |
| `osstr_encoded_bytes` | 5 | 1 | 4 | 0 | 4 | 0 | 0% |
| `layout_unchecked` | 4 | 2 | 4 | 0 | 4 | 0 | 0% |
| `disjoint_unchecked_mut` | 4 | 1 | 4 | 0 | 4 | 0 | 0% |
| `hashbrown_map_unchecked` | 3 | 1 | 3 | 0 | 3 | 0 | 0% |
| `ptr_as_ref` | 3 | 3 | 3 | 0 | 3 | 0 | 0% |
| `allocator_methods` | 2 | 1 | 2 | 0 | 2 | 0 | 0% |
| `str_mutation` | 2 | 1 | 2 | 0 | 2 | 0 | 0% |
| `static_mut` | 2 | 2 | 2 | 0 | 0 | 2 | 100% |
| `union_wrong_field` | 2 | 2 | 2 | 0 | 0 | 2 | 100% |
| `foreign_fn` | 2 | 1 | 2 | 0 | 2 | 0 | 0% |
| `ptr_swap` | 1 | 1 | 1 | 0 | 1 | 0 | 0% |
| `char_from_u32_unchecked` | 1 | 1 | 1 | 0 | 1 | 0 | 0% |
| `bytes_buf` | 1 | 1 | 1 | 0 | 1 | 0 | 0% |
| `float_to_int_unchecked` | 1 | 1 | 1 | 0 | 1 | 0 | 0% |
| `arc_strong_count` | 1 | 1 | 1 | 0 | 1 | 0 | 0% |
| `transmute_lifetime` | 1 | 1 | 1 | 0 | 1 | 0 | 0% |
| `mem_size_of_val_raw` | 1 | 1 | 1 | 0 | 0 | 1 | 100% |
| `zerocopy_unchecked` | 1 | 1 | 1 | 0 | 1 | 0 | 0% |
| `mem_zeroed_generic` | 1 | 1 | 1 | 0 | 0 | 1 | 100% |
| `arrayvec_unchecked` | 1 | 1 | 1 | 0 | 0 | 1 | 100% |
| `use_after_free` | 1 | 1 | 1 | 0 | 0 | 1 | 100% |
| `ownership_leak` | 1 | 1 | 1 | 0 | 1 | 0 | 0% |

### Noisiest rules, with examples

1. **`arch_intrinsic` (372 findings, 12/12 false alarms) and `target_feature_call`
   (68, 4/4).** Each finding says the call "requires the correct CPU feature (missing →
   SIGILL); use `is_x86_feature_detected!`" (even on AArch64). Across the whole population:
   - **252** are baseline NEON intrinsics. NEON is mandatory on every `aarch64` target.
   - **72** are SHA-2/SHA-3 intrinsics inside sha2's kernels. Those kernels are already
     `#[target_feature]` functions entered only after runtime `sha3_hwcap::get()` detection
     (`sha2/src/sha512.rs:75-77`).
   - **48** are not intrinsics at all, but memchr/aho-corasick's own functions whose names
     happen to start with something other than `v` (e.g. `memchr2_raw`, `find_raw`,
     `is_available`, flagged at `memchr/src/memchr.rs:590`).
   - **66 of 68** `target_feature_call` findings require only `neon`.

   Together these two rules are 440 findings (11%) and close to 0% useful on AArch64.
2. **`nonzero_new_unchecked` (219, 4/12 false alarms; the rest are mislabelled).** The rule
   targets `NonZero*::new_unchecked`, but only **14 of 219** findings are NonZero calls. The
   rest:
   - 152 are other types' `new_unchecked`. 83 of these have no `unsafe` on the line or in
     the 6 lines before it (recorded in `breakdown.json`), which suggests the callee is a
     safe fn. Checked by hand: aho-corasick `SmallIndex::new_unchecked`, regex-automata
     `StateID::new_unchecked` and `toml_parser::Span::new_unchecked` are all safe fns.
   - 23 are `NonNull::new_unchecked` and 19 are `Pin::new_unchecked` (each already has its
     own rule).
   - 11 have no `new_unchecked` call on the reported line at all (macro expansions, and
     tokio's `.await` desugaring at `src/lib.rs:644`).
3. **`precond_violation` (67, 4/4 false alarms).** Every finding claims an argument
   "must be nonzero" for a function that has no such requirement:
   - `StateID::new_unchecked` and `PatternID::new_unchecked`: safe constructors, where 0 is
     a valid id.
   - `LazyStateID::new`: a checked constructor that returns `Result`.
   - `time::Timestamp::__new_unchecked`: 0 seconds is the Unix epoch.

   36 of them also co-occur with `nonzero_new_unchecked`. This looks like a summary that
   inherited a NonZero niche from the field type rather than from a real precondition.
4. **`missing_send_sync_bounds` (34, 4/4 false alarms).** It flags impls whose authors chose
   the bounds deliberately and documented them:
   - zerocopy `SendSyncPhantomData<T>` holds only `PhantomData`;
   - once_cell `Lazy` is `Sync` via `OnceCell<T>: Sync, F: Send`;
   - smallvec bounds `A::Item: Send`, not the array marker `A`;
   - scopeguard's closure is unreachable through `&ScopeGuard`.

   The same rule did catch lock_api RUSTSEC-2020-0070, so it can work; it needs to look at
   what the type stores.
5. **`triomphe_unchecked` (14, 4/4 false alarms).** Fires on `std`/`alloc::sync::Arc::from_raw`
   in futures-util, futures-task, tokio and crossbeam. None of them use triomphe. Every one
   of these is a duplicate of an `arc_from_raw` finding.
6. **Name-collision misfires in other rules:**
   - `vec_set_len` on `std::fs::File::set_len` (tempfile `spooled.rs:143`);
   - `waker_from_raw` on futures `AtomicWaker::new` and mio's own `sys::Waker::new`;
   - `slice_get_unchecked` on crossbeam `OnceLock::get_unchecked` and on zerocopy
     `PtrInner::slice_unchecked`, which it reports as the deprecated `str::slice_unchecked`;
   - `arrayvec_unchecked` on `Pin::into_inner_unchecked` (hyper `rt/timer.rs:129`);
   - `mem_size_of_val_raw` on zerocopy's safe `PtrInner::size_of_val_raw`;
   - `from_bytes_unchecked` on regex-automata's safe `Accel::from_bytes_unchecked`.
7. **`mem_forget` (58, 3/4), `static_mut` (2/2), `union_field` / `union_wrong_field`
   (2/4, 2/2).**
   - `mem_forget` fires on forgetting drop guards and a zero-sized `AbortOnDrop`.
   - `static_mut` calls log's `LOGGER` and tracing-core's `GLOBAL_DISPATCH` "unguarded",
     but both are written once under an atomic state machine.
   - `union_field` flags ppv-lite86's union of plain integer arrays, where every bit
     pattern is valid.
   - `union_wrong_field` calls the documented `#[repr(C)]`-union transmute idiom (zerocopy,
     crossbeam) "immediate UB (type confusion)".
8. **Bug-tier rules.**
   - `use_after_free` (1 finding) is a false alarm on the futures-channel MPSC queue's
     `pop`: the old stub node is freed after `tail` has moved on.
   - `ownership_leak` (1) is tracing-core's documented, deliberate leak of the global
     subscriber.

   On the RustSec side, `use_after_free` remains the one rule that catches a real
   double-free (smallvec 0.6.9).
9. **`unsafe_fn_call` (1,297 findings, 32% of all; 1/12 false alarm, 1/12 real bug).** Mostly accurate, but
   it restates "uphold the callee's preconditions" at every call of every `unsafe fn`. That
   includes `#[target_feature]` safe fns called from matching contexts with no `unsafe`
   block (sha2 `store_state`, the one false alarm). The real bug in its sample is the
   crossbeam `AtomicCell` read below.

## 4. Real bugs

**No new real bug was found.** One of the 284 triaged findings is a real bug, but it is
already known upstream. The RustSec part found nothing new either: every hit was on an
already-published advisory.

The known bug is in crossbeam-utils 0.8.23's `AtomicCell` lock-based fallback
(`src/atomic/atomic_cell.rs:1101`, finding #3546, `unsafe_fn_call`). `atomic_load` first
tries an optimistic `ptr::read_volatile` without the lock, then discards the value if the
seqlock stamp changed. A concurrent locked writer makes that read a data race, which is UB
even if the value is thrown away. It is well known:
- the code comment says "In theory, data races are *always* UB";
- it is listed in the unsafe-code-guidelines
  [deliberate UB list](https://github.com/rust-lang/unsafe-code-guidelines/blob/master/resources/deliberate-ub.md);
- a fix is open as [crossbeam#1219](https://github.com/crossbeam-rs/crossbeam/pull/1219);
- a 2026-06 report, [crossbeam#1269](https://github.com/crossbeam-rs/crossbeam/issues/1269),
  was closed as a duplicate of it.

san's finding is generic ("uphold `read_volatile`'s preconditions"); it does not say "data
race". Nothing was filed or reported anywhere.

## Limitations

- **Default features only for triage.** With default features, much of tokio, hyper and
  others is compiled out. The `--all-features` pass records build status and counts only.
- **AArch64 only.** The `arch_intrinsic` / `target_feature_call` results are specific to
  `aarch64`; on `x86_64` the SIMD paths differ and the NEON argument does not apply.
- **One reader, agent-assisted.** Verdicts are one reader's reading of the code: an AI coding
  agent (Claude), with no independent second review. Several "true but
  harmless" calls rest on invariants documented outside the function (e.g. `unsafe fn`
  contracts); those were taken at face value.
- **Small per-rule samples.** Per-rule rates rest on 1–12 samples, and 70 of the 137 rules
  never fired on the top 100 crates, so nothing is known about their precision here.
- **Dependency versions.** They were resolved on the day of the run rather than pinned in
  advance; the lockfiles actually used are saved, so later runs can replay them.
- **Builds limited by the nightly.** RustSec versions that don't build on
  nightly-2026-12-09 (11 vulnerable, plus iced-x86's fixed 1.11.0) could not be evaluated.
  No attempt was made to patch them.

## Reproduce

```sh
cargo build --release                          # san-driver + cargo-san on the pinned nightly
cd docs/evaluation/2026-12-10
python3 -I san_eval.py rustsec                 # ~45 min; results/rustsec*.csv
python3 -I san_eval.py top 100                 # ~5 min;  results/top100_*.{csv,json}
python3 -I san_eval.py top-allfeatures         # ~10 min; results/top100_allfeatures.csv
python3 -I san_eval.py sample 4 12 100         # writes results/triage.csv (keeps existing verdicts)
python3 -I san_eval.py summarize               # results/per_rule.csv
python3 -I san_eval.py breakdown               # results/breakdown.json
python3 -I san_eval.py pack-locks              # results/lockfiles.tar.gz
```

Set `SAN_LOCKED=1` to reuse the published dependency versions from
`results/lockfiles.tar.gz` (cargo runs with `--locked`).

**Run this only in a throwaway VM, container or separate user account with no
credentials** (no SSH keys or agent, no GitHub/cloud tokens, no cargo registry token).
It builds a few hundred downloaded crates, and their build scripts and proc macros run
during `cargo check`. The script passes cargo only an allowlisted environment (`PATH`,
`HOME`, `USER`, `LANG`, `TERM`, `TMPDIR`, `CARGO_HOME`, `RUSTUP_HOME`, proxy and CA
variables such as `HTTPS_PROXY` and `SSL_CERT_FILE`, and the toolchain variables it sets) and clears `RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS` and
`CARGO_BUILD_RUSTFLAGS`, but a build script can still read any file the account can.

Downloads and target directories go to `$SAN_SCRATCH` (default `~/san-eval-scratch`),
outside the repo. Paths in the results are relative to the crate root; paths outside it
are written as `$SAN_SCRATCH/…` (e.g. build-script output), `$CARGO_HOME/…` (dependency
sources, e.g. pin-project-lite macro expansions) or `$TMPDIR/…`; any other absolute path
under a home or temp directory keeps only its file name. `SAN_JOBS` (default 3) sets how many
crates `top` analyzes at once. `SAN_ADVISORY_DB_REV` (default `94bf588`) pins advisory-db.

Re-running `top` today pulls whatever the latest crate versions are. To reproduce these
exact numbers, keep `results/top100_list.json`: it pins the versions and is reused when
present. For `rustsec`, advisory-db is pinned, but new crates.io releases and yanks can
still change which vulnerable/fixed versions are picked.
