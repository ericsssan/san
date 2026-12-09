# san

**A deep static analyzer for `unsafe` Rust.**

`san` (Static ANalyzer) hunts for soundness and undefined-behavior bugs in the
places the compiler can't help you: `unsafe` blocks. It plugs into the compiler
as a `rustc` driver, runs **MIR-level dataflow and typestate analysis** over your
crate, and reports the unsound `unsafe` usage that borrow-checking and Miri don't
catch statically.

132 checkers, spanning the standard library's `unsafe` surface and the most
common `unsafe`-heavy crates in the ecosystem.

> ⚠️ Status: early, actively developed (v0.1). Expect rough edges and the
> occasional false positive — see [Caveats](#caveats).

---

## Why

`unsafe` is where Rust's guarantees stop and the programmer's invariants begin.
The borrow checker steps aside; Miri only catches UB on code paths you actually
execute. `san` aims for the gap in between — **statically** flagging `unsafe`
operations whose safety preconditions look unmet, so the bug surfaces at analysis
time instead of in production.

## How it works

`san` is a [`rustc_private`](https://doc.rust-lang.org/nightly/nightly-rustc/)
driver — it reuses the real compiler front-end, so it sees exactly the same
`HIR`/`MIR` rustc does, with full type information.

```
cargo-san      cargo subcommand shim  →  forwards args
  └─ san-driver   rustc driver: runs the compiler, hands MIR to…
       └─ san     the analysis library: dataflow + typestate + 132 checkers
```

The analysis engine (`crates/san/src/analysis/`) is a proper dataflow framework:
`dataflow` fixpoint iteration, a `typestate` lattice, `transfer` functions,
function `summary` caching, and `precond` tracking — so checkers reason about
*flow-proven* facts (this pointer is dangling here, this field is uninitialized
on this path) rather than syntactic patterns.

## What it catches

The 132 checkers group into families:

- **Uninitialized memory** — `MaybeUninit::assume_init` on partially-init values,
  `mem::uninitialized`, `mem::zeroed` on non-zeroable types, sub-field init tracking
- **Raw-pointer ownership** — `Box::from_raw` / `Arc::from_raw` / `CString::from_raw`
  misuse, double-free and use-after-`into_raw`, `from_raw_parts` bounds
- **Transmute & casts** — `mem::transmute` / `transmute_copy` size & validity mismatches,
  `cast_away_const`, `float_to_int_unchecked`, `char::from_u32_unchecked`
- **Unchecked bounds** — the `*_unchecked` family: `get_unchecked`, `str`/`ascii`,
  `arrayvec`, `bitvec`, `heapless`, `hashbrown` raw entry, …
- **Allocator soundness** — `GlobalAlloc`/`Allocator` impl invariants,
  `alloc_size_overflow`, `Layout::*_unchecked`
- **Concurrency & atomics** — `AtomicPtr` from raw, atomic pointer arithmetic,
  `Arc::get_mut_unchecked`, missing `Send`/`Sync` bounds, poisoned-lock assumptions
- **FFI, inline asm & intrinsics** — foreign-fn signatures, `asm!`, arch intrinsics,
  `assert_unchecked`, `ctlz_nonzero`
- **Lifetimes & drop** — `ManuallyDrop` / `mem::forget` leaks, `size_of_val_raw`

Plus dedicated checkers for popular `unsafe`-heavy crates: `bytemuck`, `crossbeam`,
`smallvec`, `bytes`, `memmap`, `lock_api`, `matrixmultiply`, and more.

## Install & run

`san` uses compiler internals, so it requires the pinned nightly toolchain
declared in [`rust-toolchain.toml`](./rust-toolchain.toml) (`rustc-dev` +
`rust-src` components, selected automatically by `rustup` when you build).

```sh
# build the driver and cargo subcommand
cargo build --release

# analyze a crate (from that crate's directory)
cargo san
```

`cargo san` compiles the target crate through `san-driver` and prints findings as
`severity · rule_id · message` with the source location — for example, an
`Error`-level `box_from_raw` finding pointing at the line where a non-`Box`-allocated
pointer is handed to `Box::from_raw`. Severities are **Error / Warning / Info**.

## SARIF output & GitHub code scanning

`cargo san --sarif <FILE>` writes every finding to a
[SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
log in addition to the normal compiler-style output. All other arguments are
forwarded to `cargo check` as usual:

```sh
cargo san --workspace --all-targets --sarif target/san.sarif
```

The log has a single run with:

- one `rules` entry per checker (rule id, short and full description, default
  level, and a link to the checker's source),
- one result per finding, with `level` `error` / `warning` / `note`
  (san's Error / Warning / Info),
- file paths relative to the git repository root (`uriBaseId: %SRCROOT%`;
  files outside the repository keep an absolute `file://` URI) and a 1-based
  `startLine`/`startColumn`/`endLine`/`endColumn` region (columns count
  Unicode code points).

A `--sarif` run always re-analyzes every workspace crate rather than reusing
cargo's cached build, so the log is complete even when nothing changed.

To show findings as code scanning alerts, upload the log with
[`upload-sarif`](https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/uploading-a-sarif-file-to-github).
`san-driver` must run on the exact nightly it was built with, so the workflow
installs san with its pinned toolchain and keeps that toolchain selected via
`RUSTUP_TOOLCHAIN`:

```yaml
name: san
on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  security-events: write   # required to upload code scanning results

jobs:
  san:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7

      - name: Install san
        run: |
          git clone --depth 1 https://github.com/ericsssan/san "$RUNNER_TEMP/san"
          cd "$RUNNER_TEMP/san"
          toolchain=$(sed -n 's/^channel *= *"\(.*\)"/\1/p' rust-toolchain.toml)
          rustup toolchain install "$toolchain" --profile minimal \
            --component rustc-dev,llvm-tools-preview,rust-src
          cargo install --locked --path crates/san-driver
          cargo install --locked --path crates/cargo-san
          echo "RUSTUP_TOOLCHAIN=$toolchain" >> "$GITHUB_ENV"

      - name: Run san
        run: cargo san --workspace --all-targets --sarif san.sarif

      - name: Upload SARIF
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: san.sarif
          category: san
```

Findings are warnings, so `cargo san` exits non-zero only if the build itself
fails. Code scanning on private repositories requires GitHub Code Security.

## Layout

```
crates/
  cargo-san/     `cargo san` subcommand entry point
  san-sarif/     SARIF 2.1.0 writer + rule catalog (no rustc dependencies)
  san-driver/    rustc driver — runs the compiler, invokes the analysis
  san/           analysis engine + the 132 checkers
    src/analysis/   dataflow, typestate, transfer, summaries, preconditions
    src/checkers/   one module per rule
fixtures/        183 crates exercising the checkers (the test corpus)
```

## Caveats

- **Nightly-only.** Built on unstable `rustc_private` APIs and pinned to a specific
  nightly; it will need updating as those internals drift.
- **Early-stage.** Coverage is broad but depth varies by checker; false positives
  happen. Treat findings as leads to investigate, not verdicts.

## License

[MIT](./LICENSE)
