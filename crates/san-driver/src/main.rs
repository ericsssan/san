#![feature(rustc_private)]

extern crate rustc_driver;
extern crate rustc_errors;
extern crate rustc_hir;
extern crate rustc_interface;
extern crate rustc_middle;
extern crate rustc_structures;
extern crate rustc_span;

use rustc_driver::{Callbacks, Compilation};
use rustc_errors::{Diag, EmissionOverride, Level};
use rustc_interface::interface::{self, Compiler};
use rustc_middle::ty::TyCtxt;
use rustc_structures::CrateType;
use rustc_span::{FileName, Span, Symbol};

use std::{borrow::Cow, env};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const SNAPSHOT_DIAGNOSTICS_ENV: &str = "SAN_SNAPSHOT_DIAGNOSTICS";

/// What the driver does with the crate it is compiling.
#[derive(Default)]
struct SanCallbacks {
    /// Set once the compiler got as far as the analysis.
    analyzed: bool,
    /// Set in dependency mode (`cargo san --deps`) for a selected package:
    /// the record-file stem cargo san assigned to it and its manifest dir.
    dep: Option<SelectedDep>,
    /// Compile without analysis (dependency mode, crate not selected, and
    /// the driver was run as rustc itself rather than as a wrapper).
    skip: bool,
}

struct SelectedDep {
    stem: String,
    manifest_dir: PathBuf,
}

impl Callbacks for SanCallbacks {
    fn config(&mut self, config: &mut interface::Config) {
        // The checkers match the operations written in the source. The MIR
        // passes that optimized profiles add inline calls and rewrite
        // operations, so analyze the MIR an unoptimized build produces.
        config.opts.unstable_opts.mir_opt_level = Some(1);
        config.opts.unstable_opts.inline_mir = Some(false);
        // Nor is any pass turned on by name (`-Zmir-enable-passes`).
        config.opts.unstable_opts.mir_enable_passes.clear();

        // Record the SARIF findings directory in the dep-info so cargo
        // re-runs the analysis when it changes. `cargo san --sarif` uses a
        // fresh directory per run, which guarantees every workspace crate is
        // re-analyzed (and its findings captured) instead of served from
        // cargo's cache.
        let sarif_dir = env::var(san_sarif::FINDINGS_DIR_ENV).ok();
        let snapshot_diagnostics = env::var(SNAPSHOT_DIAGNOSTICS_ENV).ok();
        let unresolved = env::var(san_sarif::UNRESOLVED_ENV).ok();
        let print = env::var(san_sarif::PRINT_ENV).ok();
        let workspace = env::var(san_sarif::WORKSPACE_ENV).ok();
        config.track_state = Some(Box::new(move |sess| {
            sess.env_depinfo.borrow_mut().insert((
                Symbol::intern(san_sarif::FINDINGS_DIR_ENV),
                sarif_dir.as_deref().map(Symbol::intern),
            ));
            sess.env_depinfo.borrow_mut().insert((
                Symbol::intern(SNAPSHOT_DIAGNOSTICS_ENV),
                snapshot_diagnostics.as_deref().map(Symbol::intern),
            ));
            sess.env_depinfo.borrow_mut().insert((
                Symbol::intern(san_sarif::UNRESOLVED_ENV),
                unresolved.as_deref().map(Symbol::intern),
            ));
            sess.env_depinfo.borrow_mut().insert((
                Symbol::intern(san_sarif::PRINT_ENV),
                print.as_deref().map(Symbol::intern),
            ));
            sess.env_depinfo.borrow_mut().insert((
                Symbol::intern(san_sarif::WORKSPACE_ENV),
                workspace.as_deref().map(Symbol::intern),
            ));
        }));
    }

    fn after_analysis<'tcx>(&mut self, _compiler: &Compiler, tcx: TyCtxt<'tcx>) -> Compilation {
        self.analyzed = true;
        if env::var("SAN_DEBUG_PATHS").is_ok() {
            san::debug_print_all_paths(tcx);
        }
        if self.skip {
            return Compilation::Continue;
        }
        // Dependency mode prints only findings, so it does not list these.
        let list_unresolved =
            self.dep.is_none() && san_sarif::env_set(san_sarif::UNRESOLVED_ENV).is_some();
        let san::Report { findings, unresolved } = san::run_checks(tcx, list_unresolved);
        // Emit via span_warn for IDE / normal builds (workspace members).
        // Also emit directly to stderr so findings are visible when cargo
        // applies --cap-lints allow to dependency crates (RUSTC_WRAPPER mode).
        let cap_lints = env::var_os("RUSTC_WORKSPACE_WRAPPER").is_none()
            && env::var_os("RUSTC_WRAPPER").is_some();
        let dcx = tcx.dcx();
        let sm = tcx.sess.source_map();
        // In dependency mode cargo san prints the findings itself, per
        // dependency, from the records written below.
        // With a baseline it prints only the new ones, the same way.
        // The analyzed repository can add variables but not remove them, so a
        // run that prints says so with a variable that overrules the others.
        let quiet = self.dep.is_some()
            || (env::var_os(san_sarif::PRINT_ENV).is_none()
                && san_sarif::env_set(san_sarif::QUIET_ENV).is_some()
                && san_sarif::env_set(san_sarif::FINDINGS_DIR_ENV).is_some());
        let snapshot_diagnostics = env::var_os(SNAPSHOT_DIAGNOSTICS_ENV).is_some();
        for shown in san::identity::for_display(&findings).iter().filter(|_| !quiet) {
            let d = shown.diagnostic;
            let f = &d.finding;
            let message = if snapshot_diagnostics {
                let severity = match f.severity {
                    san::Severity::Error => "error",
                    san::Severity::Warning => "warning",
                    san::Severity::Info => "info",
                };
                Cow::Owned(format!("[{severity}] {}", f.message))
            } else {
                Cow::Borrowed(f.message.as_str())
            };
            if cap_lints {
                // span_warn is silenced for deps; print directly instead.
                let loc = sm.span_to_diagnostic_string(f.span);
                eprintln!("warning[san::{}]: {message}", f.rule_id);
                eprintln!("  --> {loc}");
                for id in &shown.ids {
                    eprintln!("  = note: id {id}");
                }
                for line in &d.detail {
                    eprintln!("  = note: {line}");
                }
            } else {
                // Forced: the compiler's flags, which are partly the analyzed
                // repository's, do not decide whether a finding is shown.
                let level = Level::Warning(Some(EmissionOverride::Forced { lint_id: None }));
                let message = format!("[san::{}] {message}", f.rule_id);
                let mut diag: Diag<'_> = Diag::new(dcx, level, message);
                diag.span(f.span);
                add_explanation(&mut diag, shown);
                diag.emit();
            }
        }
        // Notes, not warnings: they are no findings, stay out of the SARIF log
        // and cannot change the exit code.
        if list_unresolved {
            let unresolved = san::identity::for_display(&unresolved);
            for shown in &unresolved {
                let u = &shown.diagnostic.finding;
                let mut diag = dcx.struct_span_note(
                    u.span,
                    format!("[san::{}] unresolved: {}", u.rule_id, u.message),
                );
                add_explanation(&mut diag, shown);
                diag.emit();
            }
            dcx.note(format!(
                "san: {} call(s) with unresolved contract obligations in crate `{}`; \
                 only calls to functions with a safety contract are listed",
                unresolved.len(),
                tcx.crate_name(rustc_hir::def_id::LOCAL_CRATE),
            ));
        }
        if let Some(dir) = san_sarif::env_set(san_sarif::FINDINGS_DIR_ENV) {
            let dir = PathBuf::from(dir);
            match &self.dep {
                // A dependency: prefer locations inside its own package, and
                // file the records under the stem cargo san assigned to it.
                Some(dep) => {
                    let scope = with_out_dir(san_sarif::SourceScope::new(&dep.manifest_dir));
                    write_sarif_records(tcx, &findings, &dir, &dep.stem, Some(&scope), false);
                }
                None => {
                    // Repository root minus cargo's target dir; this crate's
                    // OUT_DIR (where its build script writes generated code)
                    // is excluded too, in case the target dir is somewhere
                    // unusual.
                    let scope = san_sarif::SourceScope::from_env().map(with_out_dir);
                    let stem = tcx.crate_name(rustc_hir::def_id::LOCAL_CRATE).to_string();
                    write_sarif_records(tcx, &findings, &dir, &stem, scope.as_ref(), true);
                }
            }
        }
        Compilation::Continue
    }
}

/// The identifiers and explanation under a printed diagnostic.
fn add_explanation(diag: &mut Diag<'_>, shown: &san::identity::Shown<'_>) {
    for id in &shown.ids {
        diag.note(format!("id {id}"));
    }
    for line in &shown.diagnostic.detail {
        if line.starts_with("verify") {
            diag.help(line.clone());
        } else {
            diag.note(line.clone());
        }
    }
}

/// `scope` minus this crate's `OUT_DIR`, if it has one.
fn with_out_dir(scope: san_sarif::SourceScope) -> san_sarif::SourceScope {
    match env::var_os("OUT_DIR") {
        Some(out_dir) => scope.exclude(Path::new(&out_dir)),
        None => scope,
    }
}

/// Resolve each finding to an absolute file + 1-based region and append them
/// to a record file in `dir` (named after `stem`) for `cargo san` to merge.
/// With `keep_unlocated`, a finding without a source file is recorded with an
/// empty path instead of dropped, so a baseline comparison still sees it.
fn write_sarif_records(
    tcx: TyCtxt<'_>,
    findings: &[san::identity::Diagnostic],
    dir: &Path,
    stem: &str,
    scope: Option<&san_sarif::SourceScope>,
    keep_unlocated: bool,
) {
    let cwd = env::current_dir().unwrap_or_default();
    let records: Vec<_> = findings
        .iter()
        // Only a comparison reads these, and dependency mode has none.
        .filter(|d| keep_unlocated || !d.silent)
        .filter_map(|d| {
            let f = &d.finding;
            let sm = tcx.sess.source_map();
            let (path, [start_line, start_column, end_line, end_column]) =
                match locate(tcx, f.span, &cwd, scope) {
                    Some((path, span)) => {
                        let lo = sm.lookup_char_pos(span.lo());
                        let hi = sm.lookup_char_pos(span.hi());
                        let region = [lo.line, lo.col.0 + 1, hi.line, hi.col.0 + 1];
                        (path, region.map(|n| n as u32))
                    }
                    None if keep_unlocated => (PathBuf::new(), [0; 4]),
                    None => return None,
                };
            Some(san_sarif::Record {
                path,
                start_line,
                start_column,
                end_line,
                end_column,
                rule_id: f.rule_id.to_string(),
                level: match f.severity {
                    san::Severity::Error => san_sarif::Level::Error,
                    san::Severity::Warning => san_sarif::Level::Warning,
                    san::Severity::Info => san_sarif::Level::Note,
                },
                message: f.message.clone(),
                id: d.id.clone(),
                detail: d.detail.join("\n"),
                hidden: d.hidden,
                silent: d.silent,
            })
        })
        .collect();
    let mut unit = san_sarif::unit_name(
        tcx.crate_name(rustc_hir::def_id::LOCAL_CRATE).as_str(),
        &tcx.sess.opts.cg.extra_filename,
    );
    // Cargo names a unit once. With a second name the unit could pass for
    // another one, so give it a name cargo cannot have listed.
    if extra_filenames(&env::args().collect::<Vec<_>>()) > 1 {
        unit.push_str(" (renamed)");
    }
    if let Err(e) = san_sarif::write_records(dir, stem, &target_kind(tcx), &unit, &records) {
        eprintln!(
            "san: failed to write SARIF findings to {}: {e}",
            dir.display()
        );
    }
}

/// How many times the compiler was given `-Cextra-filename`, in any spelling,
/// counting what is in `@` files. A file it cannot read the way the compiler
/// does (`@shell:`, or one that is gone) counts as two.
fn extra_filenames(args: &[String]) -> usize {
    let count = |arg: &str| usize::from(arg.replace('_', "-").contains("extra-filename="));
    args.iter()
        .map(|arg| match arg.strip_prefix('@') {
            Some(file) if file.starts_with("shell:") => 2,
            Some(file) => std::fs::read_to_string(file)
                .map_or(2, |text| text.lines().map(count).sum()),
            None => count(arg),
        })
        .sum()
}

/// The [`san_sarif::Target::kind`] of the crate being analyzed.
fn target_kind(tcx: TyCtxt<'_>) -> String {
    // A target with `harness = false` gets `--cfg test` in place of `--test`.
    let test = tcx.sess.is_test_crate()
        || tcx.sess.config.contains(&(rustc_span::sym::test, None));
    let types = tcx.crate_types();
    // A test build of a binary is told from a library's by cargo's variable.
    let kind = if env::var_os("CARGO_BIN_NAME").is_some() || (!test && types.contains(&CrateType::Executable)) {
        "bin"
    } else if types.contains(&CrateType::ProcMacro) {
        "proc-macro"
    } else {
        "lib"
    };
    format!("{kind}{}", if test { " test" } else { "" })
}

/// Map a span to a location in a real source file.
///
/// Walks from the span out through its macro call sites and picks the first
/// one in a file inside the repository (`SAN_SARIF_ROOT` minus cargo's target
/// dir, set by `cargo san --sarif`), so findings inside macros defined in dependencies or
/// std land on the call site in the analyzed code. Without a root, the first
/// span in a real local file wins.
fn locate(
    tcx: TyCtxt<'_>,
    span: Span,
    cwd: &Path,
    scope: Option<&san_sarif::SourceScope>,
) -> Option<(PathBuf, Span)> {
    let sm = tcx.sess.source_map();
    let file_of = |span: Span| -> Option<PathBuf> {
        let file = sm.lookup_source_file(span.lo());
        let FileName::Real(real) = &file.name else {
            return None;
        };
        let path = real.local_path()?;
        let path = if path.is_absolute() {
            path.to_path_buf()
        } else {
            cwd.join(path)
        };
        path.is_file().then_some(path)
    };
    if span.is_dummy() {
        return None;
    }
    let in_root = |path: &Path| scope.is_none_or(|scope| scope.relative(path).is_some());
    // Fallbacks, in order: the first span under the root ignoring
    // exclusions (the target dir can be chosen by the analyzed repo, and
    // cargo san keeps git-tracked files even inside it), then the first span
    // in any real file.
    let mut under_root = None;
    let mut fallback = None;
    let mut cur = Some(span);
    while let Some(s) = cur {
        if let Some(path) = file_of(s) {
            if in_root(&path) {
                return Some((path, s));
            }
            if under_root.is_none() && scope.is_some_and(|scope| scope.under_root(&path)) {
                under_root = Some((path.clone(), s));
            }
            fallback.get_or_insert((path, s));
        }
        cur = s.parent_callsite();
    }
    // Nothing in scope: report the best location we have (cargo san leaves
    // findings outside the repository out of the SARIF log rather than leak
    // local paths).
    under_root.or(fallback)
}

/// Dependency mode (`cargo san --deps` sets [`san_sarif::deps::SELECT_ENV`]):
/// decide whether to analyze the crate being compiled.
///
/// Returns `None` outside dependency mode. Otherwise `Some(Some(dep))` for a
/// selected package and `Some(None)` for everything else (workspace members,
/// unselected dependencies, build scripts), which is compiled by the real
/// rustc without analysis. An unreadable selection file analyzes nothing;
/// cargo san then reports the selected packages as missing.
fn dependency_mode(args: &[String]) -> Option<Option<SelectedDep>> {
    // A run over the workspace, whatever else is in the environment.
    if env::var_os(san_sarif::WORKSPACE_ENV).is_some() {
        return None;
    }
    let file = san_sarif::env_set(san_sarif::deps::SELECT_ENV)?;
    let crate_name = args
        .iter()
        .position(|a| a == "--crate-name")
        .and_then(|i| args.get(i + 1))
        .map(String::as_str)
        .or_else(|| args.iter().find_map(|a| a.strip_prefix("--crate-name=")))
        .unwrap_or_default();
    if san_sarif::deps::is_build_script(crate_name) {
        return Some(None);
    }
    let Some(manifest_dir) = env::var_os("CARGO_MANIFEST_DIR").map(PathBuf::from) else {
        return Some(None);
    };
    let selected = match std::fs::read_to_string(&file) {
        Ok(text) => san_sarif::deps::parse_selection(&text),
        Err(e) => {
            eprintln!(
                "san: cannot read the dependency selection {}: {e}",
                Path::new(&file).display()
            );
            return Some(None);
        }
    };
    Some(
        san_sarif::deps::lookup(&selected, &manifest_dir).map(|stem| SelectedDep {
            stem: stem.to_string(),
            manifest_dir,
        }),
    )
}

/// Whether the driver was given the compiler to run as its first argument, as
/// cargo does with a wrapper. Under `cargo san` that is always so, whatever the
/// compiler is called; run by hand, only an argument named `rustc` is one.
fn is_wrapper(first: Option<&str>, under_cargo_san: bool) -> bool {
    first.is_some_and(|first| {
        under_cargo_san || Path::new(first).file_stem().is_some_and(|stem| stem == "rustc")
    })
}

/// Whether to hand `args` to the real compiler, because they only ask it about
/// itself (`-vV`, `--print`). A compilation stays here whatever flags the
/// repository adds to it.
fn is_probe(args: &[String]) -> bool {
    let asks = args.iter().any(|a| {
        matches!(a.as_str(), "-vV" | "-Vv" | "--version" | "-V" | "--print")
            || a.starts_with("--print=")
    });
    // Cargo's question about the target carries the repository's flags, which
    // may look like a compilation. It reads no source: its input is stdin.
    // Only where cargo puts these counts, ahead of the repository's flags.
    let about_target = args.get(1..4).is_some_and(|a| a == ["-", "--crate-name", "___"]);
    asks && (about_target || !compiles(args))
}

/// Whether `args` ask for a compiled crate.
/// (Cargo passes a very long command line in an `@` file.)
fn compiles(args: &[String]) -> bool {
    args.iter().any(|a| {
        a.starts_with('@')
            || a.strip_prefix("--emit=")
                .is_some_and(|kinds| kinds.contains("metadata") || kinds.contains("link"))
    })
}

/// Whether running `program` would run `exe`, looking a bare name up in `path`
/// as a command does.
fn runs_file(program: &str, path: Option<&OsStr>, exe: &Path) -> bool {
    let file = if Path::new(program).components().count() > 1 {
        Some(PathBuf::from(program))
    } else {
        path.and_then(|path| {
            env::split_paths(path)
                .map(|dir| dir.join(program))
                .find(|file| file.is_file())
        })
    };
    let real = |path: &Path| path.canonicalize().ok();
    file.and_then(|file| real(&file))
        .is_some_and(|file| real(exe) == Some(file))
}

/// Run `args` (`rustc ...`) as is and return its exit code. The program may not
/// be the driver itself.
fn passthrough(args: &[String]) -> ExitCode {
    let path = env::var_os("PATH");
    if env::current_exe().is_ok_and(|me| runs_file(&args[0], path.as_deref(), &me)) {
        eprintln!(
            "error: san-driver was given itself as the compiler. Point RUSTC, or `build.rustc` \
             in the Cargo configuration, at rustc."
        );
        return ExitCode::FAILURE;
    }
    let status = std::process::Command::new(&args[0])
        .args(&args[1..])
        .status();
    let status = match status {
        Ok(status) => status,
        Err(e) => {
            eprintln!("error: san-driver failed to run the compiler {}: {e}", args[0]);
            return ExitCode::FAILURE;
        }
    };
    match status.code() {
        Some(0) => ExitCode::SUCCESS,
        Some(code) => ExitCode::from(u8::try_from(code).unwrap_or(1)),
        None => ExitCode::FAILURE,
    }
}

fn detect_sysroot() -> Option<String> {
    if let Ok(s) = env::var("SYSROOT") {
        return Some(s);
    }
    let path = env::var_os("PATH");
    if env::current_exe().is_ok_and(|me| runs_file("rustc", path.as_deref(), &me)) {
        eprintln!("error: the `rustc` on PATH is san-driver itself. Put rustc's directory first.");
        return None;
    }
    let out = std::process::Command::new("rustc")
        .arg("--print=sysroot")
        .output()
        .ok()?;
    Some(String::from_utf8(out.stdout).ok()?.trim().to_string())
}

fn main() -> ExitCode {
    let mut args: Vec<String> = env::args().collect();
    let under_cargo_san = env::var_os(san_sarif::WORKSPACE_ENV).is_some()
        || env::var_os(san_sarif::deps::SELECT_ENV).is_some();
    let wrapper_mode = is_wrapper(args.get(1).map(String::as_str), under_cargo_san);
    if wrapper_mode {
        args.remove(0);
    }

    // Cargo probes the wrapper with `san rustc -vV` to get version info.
    // Run by hand there is no other compiler to ask: `args[0]` is the driver,
    // which answers such questions itself.
    if wrapper_mode && is_probe(&args) {
        return passthrough(&args);
    }

    let mut callbacks = SanCallbacks::default();
    match dependency_mode(&args) {
        // Not selected for analysis: plain rustc.
        Some(None) if wrapper_mode => return passthrough(&args),
        Some(None) => callbacks.skip = true,
        Some(dep) => callbacks.dep = dep,
        None => {}
    }

    let has_sysroot = args
        .iter()
        .any(|a| a == "--sysroot" || a.starts_with("--sysroot="));
    if !has_sysroot {
        if let Some(sr) = detect_sysroot() {
            args.push(format!("--sysroot={sr}"));
        }
    }

    let code = rustc_driver::catch_with_exit_code(|| {
        rustc_driver::compiler_entrypoint(&args, &mut callbacks);
    });
    // Some compiler flags end a successful compilation before the analysis,
    // which would read as a crate without findings.
    if code == ExitCode::SUCCESS && compiles(&args) && !callbacks.skip && !callbacks.analyzed {
        eprintln!(
            "error: san did not analyze this crate: a compiler flag (from RUSTFLAGS or the \
             repository's Cargo configuration) stopped the compilation before the analysis"
        );
        return ExitCode::FAILURE;
    }
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(all: &str) -> Vec<String> {
        all.split(' ').map(str::to_string).collect()
    }

    #[test]
    fn the_first_argument_is_the_compiler_under_cargo_san_whatever_its_name() {
        for name in ["rustc", "/x/bin/rustc", "my-compiler", "/no/such/file", "rustc-1.0"] {
            assert!(is_wrapper(Some(name), true), "{name}");
        }
        assert!(is_wrapper(Some("/x/bin/rustc"), false));
        // Then `args[0]` stays the driver, and nothing is passed through.
        assert!(!is_wrapper(Some("my-compiler"), false));
        assert!(!is_wrapper(Some("-vV"), false));
        assert!(!is_wrapper(None, true));
    }

    #[test]
    fn the_driver_knows_itself_as_a_compiler() {
        let me = env::current_exe().unwrap();
        let (dir, name) = (me.parent().unwrap(), me.file_name().unwrap().to_str().unwrap());
        assert!(runs_file(me.to_str().unwrap(), None, &me));
        assert!(runs_file(name, Some(dir.as_os_str()), &me));
        assert!(!runs_file(name, None, &me));
        assert!(!runs_file("/no/such/file", None, &me));
    }

    #[test]
    fn a_second_extra_filename_is_seen_in_any_spelling() {
        assert_eq!(extra_filenames(&args("rustc -C extra-filename=-a")), 1);
        for second in ["-Cextra-filename=-b", "--codegen=extra_filename=-b", "-C extra-filename=-b"] {
            let all = format!("rustc -C extra-filename=-a {second}");
            assert_eq!(extra_filenames(&args(&all)), 2, "{second}");
        }
        let file = env::temp_dir().join(format!("san-driver-args-{}", std::process::id()));
        std::fs::write(&file, "-C\nextra-filename=-a\n-Cextra-filename=-b\n").unwrap();
        assert_eq!(extra_filenames(&[format!("@{}", file.display())]), 2);
        std::fs::remove_file(file).unwrap();
        for unknown in ["@shell:args", "@/no/such/file"] {
            assert_eq!(extra_filenames(&args(unknown)), 2, "{unknown}");
        }
    }

    #[test]
    fn questions_are_told_from_compilations() {
        assert!(is_probe(&args("rustc -vV")));
        let target = "rustc - --crate-name ___ --print=file-names --crate-type bin --print=cfg";
        assert!(is_probe(&args(target)));
        for flag in ["--emit=link", "--emit=metadata"] {
            assert!(is_probe(&args(&format!("{target} {flag}"))), "{flag}");
        }
        let build = "rustc --crate-name app src/lib.rs --emit=dep-info,metadata";
        assert!(!is_probe(&args(build)));
        assert!(!is_probe(&args(&format!("{build} --print=cfg"))));
        assert!(!is_probe(&args("rustc @args --print=cfg")));
        // A crate may be called `___`, and a flag may take `-` as its value.
        let lookalike = "rustc --crate-name ___ src/lib.rs --emit=metadata -L - --print=cfg";
        assert!(!is_probe(&args(lookalike)));
    }
}
