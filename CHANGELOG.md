# Changelog

All notable changes to san are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

First release, planned as 0.1.0.

### Added

- `san-driver`, a `rustc_private` driver that runs MIR dataflow and typestate
  analysis and reports unsound `unsafe` usage.
- `cargo san`, a cargo subcommand that runs `cargo check` through the driver.
- Checkers for the `unsafe` APIs of std/core/alloc and of several
  `unsafe`-heavy crates (bytemuck, crossbeam, smallvec, bytes, memmap,
  lock_api, and others).
- Safety contracts: unsafe function preconditions written as data in
  `crates/san/contracts/std.toml`, checked by one engine.
- `NonZero::new_unchecked` is checked by a contract for every integer type: a
  literal 0 is reported as a violation (severity Error). The identifiers and
  messages of these findings change, so a baseline recorded with an older
  version lists them as new; record it again as described in the README
  ("Reporting only new findings"). Other `new_unchecked` constructors are
  reported as before, under the same rule.
- `cargo san --sarif <FILE>`: SARIF 2.1.0 output for GitHub code scanning.
- `cargo san --unresolved`: notes on the contract preconditions that are
  neither checked nor named by a finding.
- Finding identifiers that do not depend on line numbers, and an explanation
  of contract findings and `--unresolved` notes: requirement, facts about the
  arguments, and what to verify.
- `cargo san --baseline <FILE>`: report only the findings an earlier SARIF log
  lacks, counting every copy a macro or `include!` makes for each kind of target,
  including calls to `unsafe fn` that a plain run does not report (those in
  constants and statics among them), name the
  targets checked, show incomplete scans, and exit 0 unless the log cannot be
  written.
- Without `--deps`, the analyzed repository's Cargo configuration, compiler
  flags and build scripts do not decide what is printed or counted: findings
  appear even with warnings turned off, a compilation that ends before the
  analysis fails the run, each target's kind is the one cargo built, and a
  `rustc-wrapper` from any Cargo configuration or `--config` is not used (set
  `RUSTC_WRAPPER` or `CARGO_BUILD_RUSTC_WRAPPER` to keep one). The repository
  still decides what gets compiled.
- `mem::transmute` is reported for `NonNull`-to-pointer and
  unit-pointer-to-integer conversions, though not for ones inside a
  `macro_rules!` body.
- Calls are checked the same way in release builds. Code under
  `cfg(debug_assertions)` differs by profile.
- A local that is mutably borrowed (including by a closure), has its raw
  address taken or is an `asm!` output keeps no non-zero facts, bounds,
  comparisons or `into_raw_fd` origin from that point: a guard on it proves
  nothing, so a requirement is met only by the range of its type. A right
  shift gives a bound only for unsigned operands, from the operand's width; an
  integer cast keeps a non-zero fact only when it keeps every bit; and a `u128`
  sum or product bound above `u64::MAX` is not recorded.
- `cargo san --deps` / `--dep`: audit of dependencies that contain `unsafe`.
- Fixture test suite (`test.sh`) with a findings snapshot and a list of known
  false positives.

### Fixed

- A guard with a negative lower bound, such as `n >= -5`, `-5 < n` or
  `if n < -5 { return }`, no longer counts as proof that `n` is not zero. Code
  behind such a guard can now warn where it was quiet: at
  `NonZero::new_unchecked`, `ctlz_nonzero` and `cttz_nonzero`, at a call to a
  function that relies on a non-zero argument (`precond_violation`), and at a
  signed `unchecked_sub`. Some of those subtractions cannot overflow; they were
  quiet only because the bound was misread. For the same reason a call to an
  `unsafe fn` can get an `unsafe_fn_call` note when the guard has the constant
  on the left, such as `-5 >= n` (#9).
- In `match n { 0 => .., _ => .. }` on an integer variable, `n` is now known to
  be non-zero in the `_` arm, and in the arms for other values. The calls above
  that need a non-zero `n` no longer warn there, nor does `s.get_unchecked(0)`
  after a match on `s.len()` (#9).
- Length contracts require a verified length source and the same receiver at
  the guard and call. Standard full-view deref and local shared or mutable
  references can carry proofs across disjoint field writes, successful
  assertions, resolved `std::convert::identity` calls, and drops without drop
  glue. Opaque calls, destructor drops, and unresolved view conversions
  remain conservative.
- Contracts: a length guard on a `Vec` now covers `v.as_slice()` and `&v[..]`
  until the `Vec` may have changed (#16).
- Unit test for the target-width `isize::MAX` bound used by
  `alloc_size_overflow` and `layout_unchecked` (#19).
- Contracts: `x.unchecked_cast::<u128>()` on a `u128` no longer warns;
  `alloc_size_overflow` and `layout_unchecked` use the target's `isize::MAX`,
  not the host's; contract type names are validated at the target's pointer
  width; `test.sh` says when a target-dependent fixture has no snapshot for
  the host instead of skipping it silently (#16).
