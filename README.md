# san

**A deep static analyzer for `unsafe` Rust.**

`san` (Static ANalyzer) hunts for soundness and undefined-behavior bugs in the
places the compiler can't help you: `unsafe` blocks. It plugs into the compiler
as a `rustc` driver, runs **MIR-level dataflow and typestate analysis** over your
crate, and reports the unsound `unsafe` usage that borrow-checking and Miri don't
catch statically.

Its checkers cover the standard library's `unsafe` surface and a number of
`unsafe`-heavy crates from the ecosystem.

> ⚠️ Status: early (0.1.0, not yet published to crates.io). Expect rough edges
> and false positives — see [What it does not do](#what-it-does-not-do).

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
       └─ san     the analysis library: dataflow + typestate + checkers + contracts
```

The analysis engine (`crates/san/src/analysis/`) is a proper dataflow framework:
`dataflow` fixpoint iteration, a `typestate` lattice, `transfer` functions,
function `summary` caching, and `precond` tracking — so checkers reason about
*flow-proven* facts (this pointer is dangling here, this field is uninitialized
on this path) rather than syntactic patterns.

## What it catches

The checkers group into families:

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

## Safety contracts

Most of san's call checks have the same shape: find calls to one unsafe
function, ask the dataflow whether its precondition holds at the call, and
report it if not. Those checks can be written as data instead of Rust: a
*contract* lists a function's requirements as predicates over its
parameters, and one engine checks every call against them. The contracts for
std, core and alloc are in
[`crates/san/contracts/std.toml`](crates/san/contracts/std.toml), compiled
into the binary.

```toml
[[fn]]
paths = ["std::vec::Vec::set_len"]                  # items paths (src/items.rs)
convention = { name = "set_len", unsafe_only = true } # also any `unsafe fn set_len`
params = ["self", "new_len"]                          # positional names (needed with a convention)
name = "set_len"                                      # shown in messages
rule = "vec_set_len"                                  # rule id of the findings
requires = [
  { id = "cap", pred = "new_len <= self.capacity()", msg = "new_len must be <= capacity()" },
]
unchecked = ["every element in old_len..new_len must be initialised"]
```

| field | meaning |
|---|---|
| `paths` | Functions the contract applies to, in the `items` path syntax: `std::char::from_u32_unchecked`, `<[T]>::split_at_unchecked`, `<u32>::unchecked_cast`, a trait method `std::convert::CheckedCastFromInt::unchecked_cast_from` (its impls match too). In debug builds a path that no longer resolves fails the fixture run. |
| `convention` | Also match any function with this name; `unsafe_only` restricts that to `unsafe fn`s. Requires `params`. |
| `params` | Parameter names by position. Without it the names come from the function's signature, and in debug builds every name a predicate uses must be one of them. |
| `name`, `rule` | The finding reads ``[san::<rule>] `<name>` — <msg>``. |
| `requires` | The requirements, each with an `id`, a predicate `pred` and the message `msg` shown when it isn't proven. |
| `unchecked` | Preconditions san can't check. They are added to the message, but never reported on their own (see [unresolved obligations](#unresolved-obligations)). |

**Predicates** are a small subset of Rust's boolean expressions, the same
syntax `#[requires(..)]` from `#![feature(contracts)]` uses:

- parameters (`self` included), integers (`0x10FFFF`, `-1`), `T::MIN` and
  `T::MAX` for an integer type or a generic parameter of the function (`T`
  in `unchecked_cast::<T>`, read from the call), `p.len()` and `p.capacity()`;
- `!=`, `<`, `<=`, `x in a..=b` / `x in a..b`, `&&`, `||` and parentheses;
- `audit`: a requirement san can't check, so every call is reported.

**Outcomes.** At each call the engine evaluates every requirement against the
dataflow state before the call, folding constant arguments:

- **proven**: silent;
- **violated**: the arguments provably break it (a constant `0` for
  `x != 0`, a value proven to lie outside a required range). Reported with
  san severity Error (SARIF level `error`), printed as a compiler warning;
  the message names the requirement;
- **unknown**: reported with san severity Warning.

The predicates map onto facts the dataflow already tracks: `x != 0` onto
non-zero facts (`if x != 0`, `x | 1`, `NonZero::get`), `i < c.len()` and
`n <= c.len()` onto length facts tied to that collection (`if i < v.len()`),
ranges onto the bounds of unsigned values (`if x <= 255`, `x & 0x7F`) and
the range of the argument's type (every `u8` fits in a `u32`). For
`unchecked_cast`, a signed guard such as `x >= 0 && x <= 255` proves that an
`i64` value fits in `u8` when both bounds hold on every path to the cast and
still apply to the value being cast.

A local that is mutably borrowed, has its raw address taken, or is an `asm!`
output can change without being assigned. From that point on san keeps no
non-zero facts, bounds, comparisons or `into_raw_fd` origin for it, so a requirement on it is proven
only by the range of its type.

For the resolved standard `Vec::set_len`, a guard using the resolved
`Vec::capacity` or `Vec::len` can prove the capacity requirement when the
receiver and guarded value match the arguments at the call. A false result
from the resolved `Vec::is_empty` proves capacity for a requested length of
one on the same receiver. The proof must hold on every incoming path.
For a `set_len` matched by name convention, the capacity requirement is
unknown. Whether the newly exposed elements are initialized is outside the
scope of this check.

The checker discards affected collection facts after writes or calls that may
change the collection. At a control-flow join, it retains a pending collection
guard only when all incoming paths agree on what the guard proves.

Length contracts recognize standard length accessors, slice and string
metadata, and the full view from standard `Vec` and `String` deref. A local
shared or mutable reference can carry a proof for its current referent.
An assignment to a disjoint struct or tuple field preserves the proof.
Successful MIR assertions, resolved `std::convert::identity` calls, and drops
that need no drop glue can preserve unrelated facts. Across other calls and
indirect assignments, a slice or string reference's length proof survives
only when MIR can establish that the receiver reference, index, and saved
length are in unaliased local storage. A write to the elements of a slice
cannot change the reference's length. Facts about mutable `Vec` or `String`
state, aliased storage, destructor drops, and assertion unwind edges
remain conservative.

A guard on a `Vec` also covers a shared slice of all of it from the resolved
`Vec::as_slice` or `&v[..]`, as long as nothing may have changed the `Vec`
since. Partial ranges, `as_mut_slice()`, and user-defined `as_slice()` or
`Deref` implementations leave the link to the original receiver unknown.

### Unresolved obligations

A call whose requirements are all proven is silent, even if its contract lists
`unchecked` preconditions, such as element initialization for `set_len`.
`cargo san --unresolved` notes each such call:

```
note: [san::vec_set_len] unresolved: `set_len` — proven: `cap`; not checked: every element in old_len..new_len must be initialised; ...
note: san: 1 call(s) with unresolved contract obligations in crate `demo`; only calls to functions with a safety contract are listed
```

These are notes, not findings: they don't change the exit code and are not
written to the SARIF log. A call with an unproven requirement is left out,
because its finding already names the unchecked preconditions. The generic
`unsafe_fn_call` finding can appear at a listed call; it does not name them.
An empty list does not mean that all `unsafe` code was checked: calls without
a contract and other unsafe operations are never listed. Nor are calls through
`fn` pointers, calls in `const` items, `const { }` blocks and `static`
initialisers, or calls in code generated by third-party derives. Calls are
checked the same way in release builds, but code under
`cfg(debug_assertions)` differs by profile, and only the code the build
compiles is checked. `--unresolved` does not work with `--deps`.

A contract with no `audit` requirement and no `unchecked` preconditions is
*complete*: proving it proves the call safe, so the generic `unsafe_fn_call`
finding stays quiet there too.

Contracts so far: `char::from_u32_unchecked`, `ctlz_nonzero`/`cttz_nonzero`,
`NonZero::new_unchecked`,
`split_at_unchecked`/`split_at_mut_unchecked` on slices and `str`, `set_len`,
and the nightly `integer_casts` family (`<uN>::unchecked_cast`,
`<iN>::unchecked_cast`, `CheckedCastFromInt::unchecked_cast_from`). Pointer
properties (non-null, aligned, valid for reads), inferred contracts and
contracts for third-party crates are planned; see
[#9](https://github.com/ericsssan/san/issues/9).

## What it does not do

Known limits, all visible in the test suite (`KNOWN_FP` in `test.sh`):

- **False positives are common.** Many checkers flag every call to their API
  and do not yet use the surrounding guard: `unwrap_unchecked` under
  `is_some()`, `unchecked_sub` under `a >= b`, `from_utf8_unchecked` after a
  successful `from_utf8`, `transmute::<u32, f32>`, `ptr::read(&x)`, `asm!("nop")`,
  `mem::forget`, `env::set_var` in a single-threaded `main`, and more. Every
  such case in the fixtures is listed in `KNOWN_FP` with the reason.
- **No interprocedural precondition reasoning.** A private helper that makes
  an unchecked call is flagged even when every caller passes proven
  arguments; facts are not carried across function boundaries.
- **Facts are not tracked through loops or closures** (elements written in a
  loop, then `assume_init` in a `map` closure), **round trips are not
  recognised** (`from_bytes_unchecked` on `to_bytes_native_endian` output,
  `from_raw_fd` on `into_raw_fd`), **type checks are not tracked**
  (`downcast_unchecked` under `is::<T>()`), and **constant lengths are not
  used** (`as_chunks_unchecked::<2>` on a 4-element array).
- **The `unsafe_fn_call` backstop re-flags calls a specific rule accepted**
  when the rule's decision is type-based, e.g. `mem::zeroed` for `usize`.
- **No float range tracking**, and constant operands are not always folded
  (for example `from_u8_unchecked(b'A')`).
- **False negatives.** san only knows the APIs it has a checker or a
  contract for; `unsafe` code that calls something else is caught at most by
  the generic `unsafe_fn_call` backstop, which reports the call without
  judging it. A quiet run is not a proof of soundness.
- **Running `cargo san` executes the analyzed crates' build scripts and proc
  macros**, like any `cargo check`; see the
  [sandbox warning](#auditing-dependencies-cargo-san---deps).
- **`--deps` does not analyze build scripts** of dependencies (but does run them).
- **Nightly-only.** It links against `rustc_private` and must run on the exact
  nightly it was built with.

Treat findings as leads to investigate, not verdicts.

## Install & run

**Toolchain.** `san` uses compiler internals, so it builds and runs only on
the nightly pinned in [`rust-toolchain.toml`](./rust-toolchain.toml)
(currently `nightly-2026-12-09`, with the `rustc-dev`, `llvm-tools-preview`
and `rust-src` components). `rustup` selects it automatically inside this
repository. It is not on crates.io yet; install from a checkout:

```sh
git clone https://github.com/ericsssan/san && cd san
toolchain=$(sed -n 's/^channel *= *"\(.*\)"/\1/p' rust-toolchain.toml)
rustup toolchain install "$toolchain" --profile minimal \
  --component rustc-dev,llvm-tools-preview,rust-src
cargo install --locked --path crates/san-driver
cargo install --locked --path crates/cargo-san
```

`cargo-san` looks for `san-driver` next to itself, then on `PATH`.

**Run** from the crate you want to analyze, on the same nightly:

```sh
# the channel from san's rust-toolchain.toml (path to your san checkout)
export RUSTUP_TOOLCHAIN=$(sed -n 's/^channel *= *"\(.*\)"/\1/p' /path/to/san/rust-toolchain.toml)
cargo san
cargo san --workspace --all-targets
```

Other arguments are passed on to `cargo check`.

`cargo san` compiles the target crate through `san-driver` and prints findings as
`severity · rule_id · message` with the source location — for example, an
`Error`-level `box_from_raw` finding pointing at the line where a non-`Box`-allocated
pointer is handed to `Box::from_raw`. Severities are **Error / Warning / Info**;
this is san's severity (and the SARIF level), and every finding, Error
included, is printed as a compiler warning.

## Reviewing findings

Every printed finding and `--unresolved` note carries an identifier:

```
warning: [san::vec_set_len] `set_len` — new_len must be <= capacity(); ...
 --> src/lib.rs:9:9
  |
9 |         v.set_len(new_len);
  |         ^^^^^^^^^^^^^^^^^^
  |
  = note: id san1-6f1d0c8a52b94e3790a4c1d8e2f7b035
  = note: requires `cap`: new_len <= self.capacity() (not proven on every path to this call)
  = note: fact: new_len is `new_len`, a `usize`
  = note: fact: self is `v`, a `&mut std::vec::Vec<i32>`
  = help: verify that `new_len <= self.capacity()` holds here with new_len = `new_len`, self = `v`
  = help: verify (san does not check this): every element in old_len..new_len must be initialised; ...
```

Findings of a [safety contract](#safety-contracts) also list each requirement
and whether it was proven, what is known about the arguments, and what is left
for you to verify. Other findings have only the identifier. In SARIF the
explanation is part of the result's message, and the identifier is in
`partialFingerprints` under `sanFindingId/v1`.

The identifier does not depend on line numbers. It is computed from the
package, crate and file, the rule and contract, the analyzed item (closures and
constants in its path are not numbered), the flagged
source text (layout and comments aside), the macro calls it was expanded from,
the functions called there and the requirements not proven. It changes when
you rename or move the file or the item, edit the flagged expression or the
arguments of such a macro call, make the same text call another function, or
change which requirements are proven. A finding on a whole item covers only the
item's header, so edits to its body do not change it. Findings that agree on
all of these, such as identical calls in one item, share an identifier and are
counted. The identifier does not include the target or `cfg`.

A position that several findings share, such as one inside a macro used twice,
is printed once, with each of their identifiers. `--deps` output prints them
under each finding too.

### Reporting only new findings

Record a baseline once, keep it (for example, commit it), and compare later
runs with it:

```sh
cargo san --workspace --all-targets --sarif san-baseline.sarif
cargo san --workspace --all-targets --sarif san.sarif --baseline san-baseline.sarif
```

With `--baseline`, compiler warnings from san are replaced by a report of the
findings the baseline does not have (and those that went from warning to
error). Findings are counted per identifier, each copy a macro or an `include!`
makes included, and separately for each kind of target: libraries, binaries and
proc macros, and their test builds. So a new copy in release code is reported
even if tests already had that finding. Record and compare with the same
command: the baseline knows nothing about a kind of target it did not build, so
everything such a target reports counts as new, and the report says so. Which of
several like findings is reported as the new one is a best guess.

The totals count what is listed: an `unsafe_fn_call` about exactly the same code
as another rule's finding is part of that finding.

A comparison also sees calls to `unsafe fn` that a plain run says nothing about,
because what the analysis knows about their arguments, or a rule that checks the
call's whole contract, quiets `unsafe_fn_call`, and calls to `unsafe fn` in
constants, statics and inline `const` blocks, which the rules do not read
otherwise. A new one is reported as new,
with a note that a run without `--baseline` does not report it.

"0 new" does not mean nothing changed. The comparison does not see:

- one finding removed and an identical one (same identifier) added: in the same
  item, the count stays the same;
- a change inside an item that has a finding on the item as a whole (such as
  `unsafe impl Send`), or a change elsewhere that makes flagged code less safe
  without changing what is listed above;
- identical alternatives of one item under different `cfg`s, each compiled by a
  different target of the same kind: they count once;
- an unsafe call written inside a macro expansion that no rule reports:
  `unsafe_fn_call` skips those;
- a branch of a function that the compiler drops as unreachable before the
  analysis, such as `if false` or `if cfg!(windows)` elsewhere;
- an untaken branch in a constant or static initializer when the compiler
  represents the condition with a scalar literal in MIR, such as the body of
  `if false` or the `else` branch of `if true`.
- anything but unsafe calls (`mem::transmute` included) in constant and static
  initializers and inline `const` blocks;
- code that was not compiled: items behind features or `cfg`s the command did
  not select, and tests without `--all-targets`. The report names the targets
  that were checked (`san: checked: ...`), not the features.

Reporting mode exits 0 whatever is found, **even when the build or the
completeness check fails** (unless you pass
[`--fail-on-new`](#failing-ci-on-new-findings)). Such a scan says `san: scan INCOMPLETE` with the
reason, adds a warning annotation under GitHub Actions, and marks the log
`executionSuccessful: false`. Do not read a green job as a finished scan, or
record a baseline from an incomplete one. It does exit non-zero when it cannot
do the run itself, for example on a bad option or when the `--sarif` log cannot
be written; an earlier log at that path is removed then, unless it is the
baseline. "Complete" covers the targets and features the command selected, not
the rest of the project.

The log given to `--sarif` has every finding in the repository's sources.
Findings elsewhere (build-script output, sources outside the repository) have
no result there. The run's `sanCounts` property counts every finding by
identifier and kind of target, those included, and `sanTargets` names the kinds
that were built. A comparison reads these two; a log without them cannot be used
as a baseline. The baseline must be a regular file of at most
64 MiB.

In the [workflow below](#running-it-in-github-actions), add
`--baseline san-baseline.sarif` to the `Run san` step. Anyone who can change
the baseline or the build can hide a finding, and the report is printed to the
job log, which is public for a public repository.

### Failing CI on new findings

Add `--fail-on-new` to a `--baseline` run to fail it when there is a new
high-confidence finding:

```sh
cargo-san san --workspace --all-targets --sarif san.sarif \
  --baseline san-baseline.sarif --fail-on-new
```

**High-confidence** means a call whose arguments provably break a
[safety contract](#safety-contracts), reported at level `error`. It counts when
the baseline lacks it, or had it as a warning. Only these can fail the run:

- `char::from_u32_unchecked` with a value that is not a `char`
  (`char_from_u32_unchecked`);
- `ctlz_nonzero` and `cttz_nonzero` with zero (`ctlz_nonzero`);
- `unchecked_cast` with a value outside the target type (`unchecked_cast`).

Nothing else does. Double free, use-after-free and out-of-bounds
`get_unchecked` are warnings, and some other rules report errors that do not
fail the run. The report still lists all new findings, and the same
[limits on what a comparison sees](#reporting-only-new-findings) apply, so
exit status 0 is not a proof of soundness.

The checked change's own manifests and build scripts decide what is analyzed,
and code in the checked repository runs during the build and can affect the
results (see [Running it in GitHub Actions](#running-it-in-github-actions)). The
gate is not a defence against a hostile change.

| exit status | with `--fail-on-new` |
|---|---|
| 0 | the scan is complete and has no new high-confidence finding |
| 3 | the scan is complete and has new high-confidence findings |
| 4 | the scan cannot say: the build or the completeness check failed, nothing in the workspace was analyzed, the baseline could not be read, or the `--sarif` log could not be written |
| 1 | san could not do the run (for example, `san-driver` or cargo could not be started) |
| 2 | bad command line |

Treat any other status as a failure too. An incomplete scan exits 4 even when
it also found something new; the report lists what it found.

The option is read from the command line only, and it cannot be combined with
`--message-format`, which skips the completeness check. What the run fails on
also depends on the baseline, so in CI take it from the base branch rather than
from the change being checked. With the
[workflow below](#running-it-in-github-actions), set `SAN_REV` to a commit that
has `--fail-on-new`, give the `analyze` job's checkout `fetch-depth: 0`, and
replace its `Run san` step. An older san does not know the option and, with
`--baseline`, exits 0 anyway, so the step first checks `--help` for it:

```yaml
      - name: Run san
        env:
          BASE: ${{ github.event.pull_request.base.sha || github.event.before }}
        run: |
          cargo-san san --help | grep -e '--fail-on-new' > /dev/null
          git show "$BASE:san-baseline.sarif" > "$RUNNER_TEMP/baseline.sarif"
          cargo-san san --workspace --all-targets --sarif san.sarif \
            --baseline "$RUNNER_TEMP/baseline.sarif" --fail-on-new
```

Commit `san-baseline.sarif` to the base branch before you turn this on. To still
upload the log when the step fails, add `if: ${{ !cancelled() }}` to the
`upload-artifact` step and to the `upload` job. A change to the workflow file
can change the check itself, so review those changes like any other.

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
  (san's Error / Warning / Info); equal findings are one result with an
  `occurrenceCount`, and an `unsafe_fn_call` about exactly the same code as
  another rule's finding is listed in that result's `sanGrouped` property
  (one about different code, such as `f(*p)`, is its own result),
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
With `--baseline` the exit status is 0 in that case too, and the report says
the scan is incomplete; with `--fail-on-new` as well it is 4.
This check is skipped, with a warning, when you pass your own
`--message-format`. A scan also counts as incomplete when san has findings from
a compiled unit that cargo did not list, as with `-Cextra-filename` in the
compiler flags: it cannot tell what kind of target they are in. The same goes
for a build script that compile-probes through the workspace wrapper when the
probe itself has a finding: `--sarif` then exits 1, and `--baseline` reports
the scan as incomplete.

A `--sarif` run always re-analyzes every workspace crate rather than reusing
cargo's cached build, so the log is complete even when nothing changed.

### The analyzed repository's settings

Without `--deps`, what san reports and how it counts it is up to `cargo san`,
not to the analyzed repository's Cargo configuration, compiler flags or build
scripts:

- findings are printed whatever the compiler's warning settings are;
- a crate whose compilation ends before the analysis fails the run;
- the kind of each target (library, binary, test) is what cargo says it built
  (with your own `--message-format`, which already skips the completeness
  check, it comes from the compiler flags instead);
- a `rustc-wrapper` set in any Cargo configuration (yours included) or with
  `--config` is not used. To keep a wrapper such as `sccache`, name it in the
  `RUSTC_WRAPPER` or `CARGO_BUILD_RUSTC_WRAPPER` environment variable.

Some settings in the analyzed repository act before `cargo-san` starts. So
that they cannot, run `cargo-san san` instead of `cargo san`, and set
`RUSTUP_TOOLCHAIN` as shown above. CI should do both.

The repository does decide **what gets compiled**: its sources, targets,
features, `cfg`s, profiles and build target. Code left out that way is not
analyzed. Its build scripts and proc macros also run as your user while san
does, and nothing here stops code that sets out to tamper with the run.

### Running it in GitHub Actions

> **`cargo san` executes the analyzed code's build scripts and proc macros**,
> exactly like `cargo check` does. Treat a run as executing the repository's
> code, and keep the job that runs it unprivileged.
>
> **The SARIF log is only as trustworthy as the code the build runs.** The
> analyzed repository's build scripts and proc macros run as the same user as
> san and can change or suppress its results, and its settings decide what gets
> compiled (see [above](#the-analyzed-repositorys-settings)). The completeness
> check catches lost results, not tampering. On untrusted pull requests
> (including from forks), review changes to build scripts, proc macros,
> manifests and `.cargo/config.toml` rather than trusting "no new alerts".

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
        # Start san directly rather than through cargo.
        run: cargo-san san --workspace --all-targets --sarif san.sarif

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

Without `--fail-on-new`, findings never change the exit code: they are emitted as
compiler warnings.
`cargo san` exits non-zero when the build fails, or when a `--sarif` or
`--deps` completeness check fails. With `--baseline` it exits 0 in
[both cases](#reporting-only-new-findings), unless you opt into
[failing on new findings](#failing-ci-on-new-findings). Pull requests from forks get a read-only token, so the `upload` job can
only publish results for branches in the repository itself. Code scanning on
private repositories requires GitHub Code Security.

## Auditing dependencies (`cargo san --deps`)

`cargo san --deps` points san at the code you did not write: it finds which of
the project's dependencies contain `unsafe` code and how much, runs san's
checkers on them, and ranks them.

> **Run it in a sandbox with no credentials.** An audit compiles every
> dependency, which runs their build scripts and proc macros: arbitrary
> third-party code, executing as your user. Use a throwaway container or VM
> (or a CI job) that has no SSH keys, cloud or registry credentials, tokens,
> or access to anything you would not hand to the dependencies' authors.

```sh
cargo san --deps                                # every dependency that gets compiled
cargo san --deps --direct                       # only direct dependencies
cargo san --dep smallvec --dep bytes@1.10.1     # only these crates
cargo san --deps --all-targets --sarif deps.sarif
```

The output is a table ranked by san's findings (errors first, then total),
then by unsafe usage, followed by every finding grouped by dependency:

```
san: analyzed 4 dependencies; unsafe counts by cargo-geiger's scanner (used code, tests excluded); build scripts are not analyzed

#  crate       version  kind    unsafe  fn  expr  impl  trait  method  findings  error  warn  note  notes
1  unsafe-dep  0.1.0    normal       6   0     6     0      0       0         3      0     3     0
2  inner-dep   0.3.0    normal       4   0     4     0      0       0         1      0     1     0
3  pm          0.1.0    build        1   0     1     0      0       0         1      0     1     0  proc-macro
1 more with no unsafe code and no findings: safe-dep 1.0.0 (forbids unsafe)

unsafe-dep 0.1.0 (path dependency):
  warning  <outside the package>/gen.rs:2:14  [san::box_from_raw] `Box::from_raw` — pointer must ...
  warning  src/lib.rs:2:15  [san::slice_get_unchecked] `get_unchecked` — index must be strictly ...
  warning  src/lib.rs:7:14  [san::box_from_raw] `Box::from_raw` — pointer must come from ...
...
warning: dependency build scripts and proc macros ran during this audit and can forge or hide its results; treat it as a guide, not proof (see the README)
```

- **unsafe**, **fn** … **method**: unsafe usage counted by
  [cargo-geiger](https://github.com/rust-secure-code/cargo-geiger)'s scanner
  (the `geiger` crate): unsafe functions, expressions inside unsafe blocks,
  unsafe impls, unsafe traits and unsafe methods. Like `cargo geiger`'s
  "used" counts, only the files the compiler actually read for this build
  are scanned (from rustc's dep-info), and `#[cfg(test)]` code is skipped.
  Files outside the package (build-script output in `OUT_DIR`) are not
  counted. *forbids unsafe* means the crate root has
  `#![forbid(unsafe_code)]`.
- **kind**: `normal` (linked into your program), `build` (runs only at build
  time: build-dependencies, proc macros and their dependencies) or `dev`
  (dev-dependencies, compiled with `--all-targets`/`--tests`).
- Other arguments go to `cargo check` as usual (`--features`,
  `--all-targets`, `--target`, `-p`, ...). Only dependencies that this
  build compiles are analyzed and listed; for example dev-dependencies
  need `--all-targets`.
- `--direct` limits the audit to direct dependencies of the workspace
  members; `--dep NAME` or `--dep NAME@VERSION` (repeatable) to named
  crates. Both can be combined, in which case every named crate must be a
  direct dependency. A `--dep` that selects nothing is an error.

### What gets analyzed

- **Library targets** of the selected dependencies, including proc-macro
  crates (listed with kind `build` and a `proc-macro` note), are analyzed.
- **Build scripts** (`build.rs`) of dependencies are compiled and run, as in
  any build, but never analyzed: they are not part of your program.
- **Generated code** that a build script writes into `OUT_DIR` and the crate
  `include!`s (bindgen output in `-sys` crates, prost, ...) is **not counted**
  in the unsafe columns, so such crates can look less unsafe than they are.
  san's checkers do run on it (it is part of the crate), but those findings
  have no location inside the package: they are listed as
  `<outside the package>/<file>` and appear in the SARIF log without a
  location.
- **Your workspace crates** are compiled normally and not analyzed; run
  plain `cargo san` for them.
- **The standard library** is never re-analyzed: cargo does not compile it
  (it ships prebuilt), and with `-Zbuild-std` its crates are not selected.

How: `cargo san` normally sets `RUSTC_WORKSPACE_WRAPPER`, which cargo
applies to workspace members only, so dependencies never reach san. In
dependency mode it sets `RUSTC_WRAPPER` instead, so every crate cargo
compiles goes through `san-driver`, and passes the driver a list of the
selected packages (by manifest directory). The driver analyzes those and
hands every other crate straight to the real `rustc`. The audit builds in
its own target directory (`target/san-deps`, unless you pass
`--target-dir`), so it does not invalidate your normal build cache, and
re-analyzes the selected dependencies on every run instead of reusing
cached results.

### Environment and network

- `cargo metadata` runs first with your full environment and with the
  audited project's own cargo configuration (`.cargo/config.toml`) and
  toolchain selection (`rust-toolchain.toml`). It resolves the dependency
  graph and downloads the packages (so private registries and git
  credentials work) but does not run any of the dependencies' code. It does
  trust the project itself: the audit is for the dependencies of a project
  you trust, not for a project you don't (a hostile `rust-toolchain.toml`
  or cargo config can run code before any sandboxing by san).
- The build then runs `--offline`, with an environment reduced to an
  allowlist: `PATH`, `HOME`, locale and temp-dir variables, toolchain
  selection (`RUSTUP_*`, `CARGO_HOME`, the library path the nightly needs),
  and build settings such as `RUSTFLAGS`, `CARGO_BUILD_*`,
  `CARGO_PROFILE_*`, `CC`/`CFLAGS`. Everything else, such as `GITHUB_TOKEN`,
  `AWS_*`, `SSH_AUTH_SOCK`, `CARGO_REGISTRY_TOKEN`, `CARGO_REGISTRIES_*` and
  proxy settings, is withheld. Pass `--keep-env VAR` for a variable a
  dependency's build genuinely needs.
- This keeps secrets in your *environment* away from the build. It does not
  stop build scripts reading files your user can read (`~/.ssh`,
  `~/.cargo/credentials.toml`, ...), opening network connections, or
  tampering with the results; hence the sandbox. san's own settings
  (`SAN_SARIF_DIR`, `SAN_DEPS_SELECT`) cannot be hidden from build scripts
  either, since cargo passes its environment on to them.

### Dependency SARIF

With `--deps`, `--sarif <FILE>` writes a **separate** SARIF 2.1.0 log for the
dependency findings. Dependency sources are not in your repository, so the
log is not meant for GitHub code scanning (whose alerts must point at
repository files) but for archiving, diffing between audits, or other SARIF
tools:

- the run has `automationDetails.id` `san-deps/`, and `rules` lists the rules
  that have results;
- each result's location is relative to its package root, through a
  per-package `uriBaseId` (`<name>-<version>`). In `originalUriBaseIds`,
  crates.io packages resolve to their source on docs.rs
  (`https://docs.rs/crate/<name>/<version>/source/`); other sources carry
  only a description (`path dependency`, `git <url> <commit>`, `registry
  <scheme://host>`; URLs lose credentials, query strings and fragments,
  registries are shown by host only since index paths can carry tokens, and
  local `file:` registries and repositories are shown as `(local)`). The log
  contains no local paths. A finding outside its package (in build-script output) has no
  location;
- each result has `properties.dependency` (`name@version`) and
  `properties.dependencyKind`;
- `runs[0].properties.dependencies` holds the ranked table: for each
  dependency its rank, name, version, source, kind, geiger counts and
  finding counts.

`cargo san --deps` exits non-zero if the build fails, if a selected
dependency was compiled but left no findings record, if a record was written
under different settings than cargo san passed (e.g. a `.cargo/config.toml`
`[env]` override), or if the selection file changed during the build; the
log is then marked `executionSuccessful: false`.

**These checks catch lost records and configuration mistakes; they are not
tamper detection, and a clean run is not proof of integrity.** Dependency
build scripts and proc macros run as your user while the audit is in
progress and can forge or hide its results: write records that look
complete, edit the selection and put it back, or change files san reads.
Every run prints a warning saying so (also recorded in the SARIF log). Treat
the audit as a guide to where to look, not as proof that a dependency is
sound.

## Layout

```
crates/
  cargo-san/     `cargo san` subcommand entry point (+ `--deps` audit mode)
  san-sarif/     SARIF 2.1.0 writer + rule catalog (no rustc dependencies)
  san-driver/    rustc driver — runs the compiler, invokes the analysis
  san/           analysis engine, the checkers and the contract engine
    contracts/      safety contracts as data (std.toml)
    src/analysis/   dataflow, typestate, transfer, summaries, preconditions
    src/checkers/   one module per rule
    src/contracts/  contract loader, predicate parser, ContractChecker
fixtures/        one small crate per case, positive and `_safe` negative (the test corpus)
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
- Every fixture's findings must also match `fixtures/findings.snap` exactly:
  one `<fixture> <rule>@<file>:<line> <level> [<severity>] <message>` per
  finding, with both the compiler diagnostic level and san's severity.
  The snapshot compares the message on the diagnostic header line and omits
  multiline message continuations.
  Findings without a location use `<rule>@no-location`. Changes to the
  findings, their locations, severities, or messages fail the run. After
  an intended change, `./test.sh --update-snapshot [fixture ...]` rewrites the
  lines of the fixtures that ran; review the diff before committing it.
  Fixtures with target-specific code (`TARGET_DEPENDENT` in `test.sh`) are
  keyed by host triple, and are compared only on platforms that recorded them.

## License

[MIT](./LICENSE)
