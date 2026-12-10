# Evaluations

Runs of san on real-world code. Each directory holds a report, the script that produced
it, and the raw results.

**Safety:** the scripts here download crates from crates.io and run `cargo check` on them,
which executes their build scripts and proc macros. Run them only in a throwaway VM,
container or separate user account that holds no credentials (no SSH keys or agent, no
GitHub/cloud tokens, no cargo registry token).

| Date | Toolchain / commit | Scope | Report |
|---|---|---|---|
| 2026-12-10 | nightly-2026-12-09, `90245ce` | 54 RustSec advisories cited by checkers; top 100 crates.io crates; 284 triaged findings | [REPORT.md](2026-12-10/REPORT.md) |
