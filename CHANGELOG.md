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
- `cargo san --sarif <FILE>`: SARIF 2.1.0 output for GitHub code scanning.
- `cargo san --deps` / `--dep`: audit of dependencies that contain `unsafe`.
- Fixture test suite (`test.sh`) with a findings snapshot and a list of known
  false positives.
