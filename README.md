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
- file paths relative to the git repository root (`uriBaseId: %SRCROOT%`) and
  a 1-based `startLine`/`startColumn`/`endLine`/`endColumn` region (columns
  count Unicode code points). A finding inside a macro from a dependency or std
  points at the macro's call site in your code.

The log contains no absolute paths. A finding that cannot be placed in a
repository file is left out of the log. It is still printed, and the number
left out is reported on stderr and as a warning in the log's
`invocations[0].toolExecutionNotifications`. That includes code a build script
generates into cargo's target directory (e.g. bindgen or prost output pulled in
with `include!`), since it is not in git. Files git tracks are never left out
(except a tracked symlink whose target is untracked: symlinks are resolved
first), and outside a git checkout nothing in the target directory is left out
either.

`cargo san --sarif` also checks that the analysis is complete: every workspace
crate cargo compiled must have left its findings record, written under the
`SAN_SARIF_*` settings `cargo san` passed. If not (for example because the
repository's `.cargo/config.toml` overrides them with an `[env]` entry), it
exits non-zero, prints why, and marks the log `executionSuccessful: false`.
This check is skipped, with a warning, when you pass your own
`--message-format`.

A `--sarif` run always re-analyzes every workspace crate rather than reusing
cargo's cached build, so the log is complete even when nothing changed.

### Running it in GitHub Actions

> **`cargo san` executes the analyzed code's build scripts and proc macros**,
> exactly like `cargo check` does. Treat a run as executing the repository's
> code, and keep the job that runs it unprivileged.
>
> **The SARIF log is only as trustworthy as the code the build runs.** The
> analyzed repository's `.cargo/config.toml` (`[env]`, `rustflags`, target
> settings), build scripts and proc macros run as the same user as san and can
> change or suppress its results. The completeness check above catches some of
> this, not all of it. On untrusted pull requests (including from forks),
> review changes to those files rather than trusting "no new alerts".

The sample below therefore uses two jobs:

- `analyze` has only `contents: read`. It runs san and uploads `san.sarif` as a
  workflow artifact.
- `upload` runs no repository code and is the only job with
  `security-events: write`. It sends the artifact to
  [code scanning](https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/uploading-a-sarif-file-to-github).
  It checks out the sources (without building anything) so `upload-sarif`
  can fingerprint results; without them, alerts are duplicated when lines move.

san is installed from a pinned commit (`SAN_REV`). Set it to a full commit SHA
of [ericsssan/san](https://github.com/ericsssan/san/commits/main) that includes
`--sarif`, and bump it deliberately after reviewing the changes. Don't track a
branch. The actions themselves are pinned to commit SHAs for the same
reason. `san-driver` must run on the exact nightly it was built with, so the
install step reads the nightly from san's `rust-toolchain.toml` at that commit
and keeps it selected via `RUSTUP_TOOLCHAIN`.

```yaml
name: san
on:
  push:
    branches: [main]
  pull_request:

permissions: {}

jobs:
  analyze:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    env:
      # Full commit SHA of ericsssan/san to install. Bump deliberately.
      SAN_REV: <full-commit-sha>
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false

      - name: Install san
        run: |
          git init -q "$RUNNER_TEMP/san"
          cd "$RUNNER_TEMP/san"
          git fetch -q --depth 1 https://github.com/ericsssan/san "$SAN_REV"
          git checkout -q FETCH_HEAD
          toolchain=$(sed -n 's/^channel *= *"\(.*\)"/\1/p' rust-toolchain.toml)
          rustup toolchain install "$toolchain" --profile minimal \
            --component rustc-dev,llvm-tools-preview,rust-src
          cargo install --locked --path crates/san-driver
          cargo install --locked --path crates/cargo-san
          echo "RUSTUP_TOOLCHAIN=$toolchain" >> "$GITHUB_ENV"

      - name: Run san
        run: cargo san --workspace --all-targets --sarif san.sarif

      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          name: san-sarif
          path: san.sarif

  upload:
    needs: analyze
    runs-on: ubuntu-latest
    permissions:
      security-events: write   # upload code scanning results
      actions: read            # needed by upload-sarif on private repositories
      contents: read           # needed by upload-sarif on private repositories
    steps:
      # Source files only (no build, no repo code runs): upload-sarif reads
      # them to compute partialFingerprints, which keep alerts stable when
      # lines move.
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false

      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2
        with:
          name: san-sarif

      - name: Upload SARIF
        uses: github/codeql-action/upload-sarif@819595899d1cfe1cc8699600736abce75d59edb3 # v4.39.6
        with:
          sarif_file: san.sarif
          category: san
```

Findings are warnings, so `cargo san` exits non-zero only if the build itself
fails. Pull requests from forks get a read-only token, so the `upload` job can
only publish results for branches in the repository itself. Code scanning on
private repositories requires GitHub Code Security.

## Layout

```
crates/
  cargo-san/     `cargo san` subcommand entry point
  san-sarif/     SARIF 2.1.0 writer + rule catalog (no rustc dependencies)
  san-driver/    rustc driver — runs the compiler, invokes the analysis
  san/           analysis engine + the 132 checkers
    src/analysis/   dataflow, typestate, transfer, summaries, preconditions
    src/checkers/   one module per rule
fixtures/        305 crates exercising the checkers (the test corpus)
```

## Tests

- `cargo test --workspace` runs unit tests for the analysis domains (joins,
  widening, value ranges, collection facts).
- `./test.sh [fixture ...]` builds each fixture under `san-driver`. A positive
  fixture must report its expected rule; a negative one must report nothing.
  Every checker module has a negative twin, `fixtures/<module>_safe`, with safe
  use of the same API. Where a checker still flags that code, the exact finding
  is listed in `KNOWN_FP` in `test.sh` with the reason; fixing it turns the entry
  into an XPASS, which fails the run until the entry is removed.

## Caveats

- **Nightly-only.** Built on unstable `rustc_private` APIs and pinned to a specific
  nightly; it will need updating as those internals drift.
- **Early-stage.** Coverage is broad but depth varies by checker; false positives
  happen. Treat findings as leads to investigate, not verdicts.

## License

[MIT](./LICENSE)
