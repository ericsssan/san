use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Write as _};
use std::path::{Path, PathBuf};
use std::process::{self, Command, Stdio};

mod baseline;
mod deps;

const USAGE: &str = "\
Usage: cargo san [--sarif <FILE> [--baseline <FILE> [--fail-on-new]]] [--unresolved]
                 [CARGO CHECK OPTIONS]
       cargo san --deps [--direct] [--dep <SPEC>]... [--keep-env <VAR>]...
                 [--sarif <FILE>] [CARGO CHECK OPTIONS]

Options:
    --sarif <FILE>     Also write findings as a SARIF 2.1.0 log to FILE
                       (for GitHub code scanning). Paths in the log are
                       relative to the git repository root. With --deps,
                       a separate log of dependency findings (see README).
    --baseline <FILE>  Reporting mode: print only the findings that are not in
                       FILE (a log from an earlier --sarif run), say whether
                       the scan is complete, and exit 0 whatever is found, even
                       if the build or the completeness check failed. A --sarif
                       log that cannot be written still exits non-zero. Record and
                       compare with the same targets; what is not compared is
                       listed in the README.
    --fail-on-new      With --baseline: exit 3 if there are new high-confidence
                       findings and 4 if the scan is incomplete, instead of 0.
                       Not with --message-format.
    --unresolved       Also note each call whose checked safety requirements
                       are proven but whose contract has preconditions san
                       does not check. Not with --deps.

Dependency audit (builds third-party code: run it in a sandbox):
    --deps             Analyze the project's dependencies instead of its
                       workspace crates, and rank them by san findings and
                       unsafe usage (counted with cargo-geiger's scanner)
    --direct           Only direct dependencies of the workspace members
    --dep <SPEC>       Only this dependency, NAME or NAME@VERSION
                       (repeatable; implies --deps)
    --keep-env <VAR>   Pass VAR through to the build (repeatable). The build
                       otherwise sees only a fixed allowlist of variables.

All other options are forwarded to `cargo check`; see `cargo check --help`.";

fn find_san_driver() -> Option<PathBuf> {
    // When installed, san-driver lives next to cargo-san.
    // During development both land in target/{debug,release}/.
    if let Ok(exe) = env::current_exe() {
        let sibling = exe.with_file_name("san-driver");
        if sibling.exists() {
            return Some(sibling);
        }
    }
    // Fallback: search PATH.
    env::var_os("PATH").and_then(|paths| {
        env::split_paths(&paths).find_map(|dir| {
            let candidate = dir.join("san-driver");
            candidate.exists().then_some(candidate)
        })
    })
}

/// Arguments after `cargo san`, split into san's own options and the rest,
/// which are forwarded to `cargo check`.
#[derive(Debug, Default, PartialEq, Eq)]
struct Args {
    sarif: Option<PathBuf>,
    unresolved: bool,
    baseline: Option<PathBuf>,
    /// Opted into a failing exit. Only the command line sets it, so nothing in
    /// the analyzed repository can unset it.
    fail_on_new: bool,
    /// Dependency mode (`--deps`, `--dep`).
    deps: Option<deps::DepsArgs>,
    help: bool,
    cargo: Vec<String>,
}

/// Whether `arg` is an option that looks like `--fail-on-new` misspelled. No
/// option of `cargo check` does.
fn resembles_fail_on_new(arg: &str) -> bool {
    let dash = |c: char| matches!(c, '-' | '\u{2013}' | '\u{2014}');
    if !arg.starts_with(dash) {
        return false;
    }
    let name = arg.trim_start_matches(dash).split('=').next().unwrap_or_default();
    let name = name.to_ascii_lowercase().replace('_', "-");
    name.starts_with("fail") || name.contains("on-new")
}

/// Value of san option `flag` at `arg` (`--flag value` or `--flag=value`),
/// taking the value from `it` in the first form. A value starting with `-`
/// is rejected, so the next flag is never swallowed as a value.
fn option_value<'a>(
    flag: &str,
    arg: &'a str,
    it: &mut impl Iterator<Item = &'a String>,
) -> Option<Result<&'a str, String>> {
    let value = if arg == flag {
        it.next().map(String::as_str).unwrap_or("")
    } else {
        arg.strip_prefix(flag)?.strip_prefix('=')?
    };
    Some(if value.is_empty() || value.starts_with('-') {
        Err(format!("`{flag}` requires a value"))
    } else {
        Ok(value)
    })
}

fn parse_args(args: &[String]) -> Result<Args, String> {
    let mut out = Args::default();
    let mut deps = deps::DepsArgs::default();
    let (mut deps_mode, mut deps_options) = (false, false);
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        if arg == "--" {
            // Everything after `--` belongs to cargo untouched.
            out.cargo.push(arg.clone());
            out.cargo.extend(it.by_ref().cloned());
            break;
        }
        if arg == "--unresolved" {
            out.unresolved = true;
            continue;
        }
        if arg == "--fail-on-new" {
            out.fail_on_new = true;
            continue;
        }
        // Cargo would reject it, and reporting mode would then exit 0.
        if arg.starts_with("--fail-on-new=") {
            return Err("`--fail-on-new` takes no value".into());
        }
        if resembles_fail_on_new(arg) {
            return Err(format!("unknown option `{arg}`"));
        }
        if arg == "--deps" {
            deps_mode = true;
            continue;
        }
        if arg == "--direct" {
            deps.direct = true;
            deps_options = true;
            continue;
        }
        if let Some(spec) = option_value("--dep", arg, &mut it) {
            deps.only.push(spec?.to_string());
            deps_mode = true;
            continue;
        }
        if let Some(var) = option_value("--keep-env", arg, &mut it) {
            deps.keep_env.push(var?.to_string());
            deps_options = true;
            continue;
        }
        if let Some(path) = option_value("--baseline", arg, &mut it) {
            out.baseline = Some(PathBuf::from(path?));
            continue;
        }
        let sarif = if arg == "--sarif" {
            Some(it.next().map(String::as_str).unwrap_or(""))
        } else {
            arg.strip_prefix("--sarif=")
        };
        if let Some(path) = sarif {
            // Don't swallow the next flag (`--sarif --all-targets`) as a file
            // name; `./-file` still works for the odd name starting with `-`.
            if path.is_empty() || path.starts_with('-') {
                return Err("`--sarif` requires a file path".into());
            }
            out.sarif = Some(PathBuf::from(path));
        } else {
            if arg == "-h" || arg == "--help" {
                out.help = true;
            }
            out.cargo.push(arg.clone());
        }
    }
    if deps_options && !deps_mode {
        return Err("`--direct` and `--keep-env` require `--deps`".into());
    }
    if out.unresolved && deps_mode {
        return Err("`--unresolved` does not work with `--deps`".into());
    }
    if out.baseline.is_some() && (out.sarif.is_none() || deps_mode) {
        return Err("`--baseline` requires `--sarif` and does not work with `--deps`".into());
    }
    // What is left of these in cargo's arguments came after `--`.
    if out.cargo.iter().any(|a| resembles_fail_on_new(a)) {
        return Err("`--fail-on-new` must be spelled so and come before `--`".into());
    }
    if out.fail_on_new {
        if out.baseline.is_none() {
            return Err("`--fail-on-new` requires `--baseline`".into());
        }
        // The log would replace the baseline, and the next run would compare
        // with it.
        let real = |path: &Option<PathBuf>| path.as_ref().and_then(|p| fs::canonicalize(p).ok());
        if real(&out.baseline).is_some_and(|b| real(&out.sarif) == Some(b)) {
            return Err("`--fail-on-new` needs different `--sarif` and `--baseline` files".into());
        }
        // Without cargo's messages the scan cannot be checked for completeness.
        if message_format_given(&out.cargo) {
            return Err("`--fail-on-new` does not work with `--message-format`".into());
        }
    }
    out.deps = deps_mode.then_some(deps);
    Ok(out)
}

/// Give each of `vars` an empty value for the compiler, over any `[env]` entry:
/// command-line `--config` comes before configuration files. `relative` is set
/// too: an entry's `relative = true` would turn the empty value into a path.
/// Goes before a `--` separator.
fn cargo_args_with_empty_env<'a>(
    cargo_args: &mut Vec<String>,
    vars: impl Iterator<Item = &'a str>,
) {
    let mut at = cargo_args.iter().position(|a| a == "--").unwrap_or(cargo_args.len());
    for var in vars {
        for setting in ["value=''", "force=true", "relative=false"] {
            let setting = format!("env.{var}.{setting}");
            cargo_args.splice(at..at, ["--config".to_string(), setting]);
            at += 2;
        }
    }
}

/// Value of `flag` (e.g. `--manifest-path`) among the forwarded cargo
/// arguments, if any.
fn cargo_flag<'a>(cargo_args: &'a [String], flag: &str) -> Option<&'a str> {
    let mut it = cargo_args.iter();
    while let Some(a) = it.next() {
        if a == "--" {
            break;
        }
        if a == flag {
            return it.next().map(String::as_str);
        }
        if let Some(p) = a.strip_prefix(flag).and_then(|r| r.strip_prefix('=')) {
            return Some(p);
        }
    }
    None
}

/// Whether the user chose their own `--message-format`.
fn message_format_given(cargo_args: &[String]) -> bool {
    cargo_args
        .iter()
        .take_while(|a| *a != "--")
        .any(|a| a.starts_with("--message-format"))
}

/// Exit status with `--fail-on-new` when there are new high-confidence findings.
const EXIT_NEW_FINDINGS: i32 = 3;
/// Exit status with `--fail-on-new` when the scan cannot say there are none.
const EXIT_INCOMPLETE: i32 = 4;

/// The exit status `--fail-on-new` asks for, and why. An incomplete scan comes
/// first: what it counts as new cannot be relied on either way.
fn gate(complete: bool, new: usize) -> (i32, String) {
    let found = format!("{new} new high-confidence finding(s)");
    match (complete, new) {
        (false, _) => (
            EXIT_INCOMPLETE,
            format!("failing: the scan is incomplete ({found} in what was compared)"),
        ),
        (true, 0) => (0, found),
        (true, _) => (EXIT_NEW_FINDINGS, format!("failing: {found}")),
    }
}

fn manifest_path(cargo_args: &[String]) -> Option<&str> {
    cargo_flag(cargo_args, "--manifest-path")
}

/// What san needs from `cargo metadata`.
#[derive(Debug, Default, PartialEq, Eq)]
struct Metadata {
    /// Top-level `target_directory`.
    target_dir: Option<PathBuf>,
    /// Package ids of the workspace members (the crates san-driver analyzes).
    members: HashSet<String>,
}

/// Parse `cargo metadata` JSON with a real JSON parser, reading top-level
/// keys only: package metadata (`[package.metadata]`) appears earlier in the
/// output and may itself contain keys of the same names.
fn parse_metadata(json: &str) -> Option<Metadata> {
    let value: serde_json::Value = serde_json::from_str(json).ok()?;
    Some(Metadata {
        target_dir: value
            .get("target_directory")
            .and_then(|v| v.as_str())
            .map(PathBuf::from),
        members: value
            .get("workspace_members")?
            .as_array()?
            .iter()
            .filter_map(|m| m.as_str().map(str::to_string))
            .collect(),
    })
}

fn cargo_metadata(cargo_args: &[String]) -> Option<Metadata> {
    let mut metadata = Command::new("cargo");
    metadata.args(["metadata", "--format-version", "1", "--no-deps"]);
    if let Some(mp) = manifest_path(cargo_args) {
        metadata.args(["--manifest-path", mp]);
    }
    parse_metadata(&command_stdout(&mut metadata)?)
}

/// Compiled units per record-file stem: one entry for every
/// `compiler-artifact` message of a workspace member (lib, bin, test
/// variants, build script), keyed like the driver's record files.
#[derive(Debug, Default)]
struct Units {
    expected: HashMap<String, usize>,
    /// Units cargo reused from cache, so the driver never ran on them.
    fresh: Vec<String>,
    /// The units by name and kind, to say what was checked.
    checked: Vec<String>,
    /// The [`san_sarif::Target::kind`] of each unit, by its name.
    kinds: HashMap<String, &'static str>,
}

impl Units {
    /// Record one line of cargo's JSON stdout. Returns `false` if the line
    /// is not a cargo JSON message (it should then be passed through).
    fn observe(&mut self, line: &str, members: &HashSet<String>) -> bool {
        let Ok(msg) = serde_json::from_str::<serde_json::Value>(line) else {
            return false;
        };
        if msg["reason"] != "compiler-artifact" {
            return true;
        }
        let in_workspace = msg["package_id"]
            .as_str()
            .is_some_and(|id| members.contains(id));
        let Some(name) = msg["target"]["name"].as_str() else {
            return true;
        };
        if in_workspace {
            let stem = san_sarif::record_stem(&name.replace('-', "_"));
            if msg["fresh"] == true {
                self.fresh.push(stem.clone());
            }
            *self.expected.entry(stem).or_insert(0) += 1;
            let kind = msg["target"]["kind"][0].as_str().unwrap_or_default();
            // Libraries and binaries have test variants of their own.
            let test = msg["profile"]["test"] == true && kind != "test";
            for file in msg["filenames"].as_array().into_iter().flatten() {
                let file = file.as_str().map(Path::new);
                let Some(unit) = file.and_then(|f| f.file_stem()).and_then(|f| f.to_str()) else {
                    continue;
                };
                let unit = unit.strip_prefix("lib").unwrap_or(unit);
                self.kinds.insert(unit.to_string(), target_kind(&msg));
            }
            self.checked.push(match kind {
                "custom-build" => "build script".to_string(),
                _ => format!("{name} ({kind}{})", if test { " test" } else { "" }),
            });
        }
        true
    }

    /// Give each target the kind cargo built it as: what the compiler was told
    /// is partly up to the analyzed repository. What cargo did not list (a build script's own run
    /// of the compiler, say) is a kind of its own, so it stands for nothing
    /// else in a baseline.
    fn set_kinds(&self, targets: &mut Vec<san_sarif::Target>) {
        targets.retain_mut(|t| {
            t.kind = match self.kinds.get(&t.unit) {
                Some(kind) => kind.to_string(),
                // A build script's artifact is not named after its unit.
                None if san_sarif::deps::is_build_script(&t.unit) => "bin".to_string(),
                None => "unlisted".to_string(),
            };
            t.kind != "unlisted" || !t.records.is_empty()
        });
    }

    /// Crates with fewer record files than compiled units, as
    /// `(stem, expected, found)`.
    fn missing(&self, found: &HashMap<String, usize>) -> Vec<(String, usize, usize)> {
        let mut missing: Vec<_> = self
            .expected
            .iter()
            .filter_map(|(stem, &want)| {
                let got = found.get(stem).copied().unwrap_or(0);
                (got < want).then(|| (stem.clone(), want, got))
            })
            .collect();
        missing.sort();
        missing
    }
}

/// Why a scan with findings in units cargo did not list is incomplete: without
/// their kinds, a baseline cannot tell a library's findings from its tests'.
fn unlisted_problem(targets: &[san_sarif::Target]) -> Option<String> {
    let mut units: Vec<_> = targets
        .iter()
        .filter(|t| t.kind == "unlisted")
        .map(|t| format!("`{}`", san_sarif::printable(&t.unit)))
        .collect();
    units.sort();
    units.dedup();
    (!units.is_empty()).then(|| {
        format!(
            "san has findings from compiled units that cargo did not list ({}), so it cannot \
             tell whether they are in a library, a binary or a test. Check for \
             -Cextra-filename in the compiler flags, or a build script that runs the compiler.",
            units.join(", ")
        )
    })
}

/// Whether a line of a Cargo configuration sets `build.rustc-wrapper`.
fn sets_wrapper(line: &str) -> bool {
    let line = line.trim_start();
    let line = line.strip_prefix("build.").unwrap_or(line);
    line.strip_prefix("rustc-wrapper")
        .and_then(|rest| rest.trim_start().strip_prefix('='))
        .is_some_and(|value| !matches!(value.trim(), "\"\"" | "''"))
}

/// Whether `--config`, or a configuration file Cargo reads from `cwd`, names a
/// `rustc-wrapper`. Only good enough for a note: it does not parse TOML.
fn wrapper_configured(cargo_args: &[String], cwd: &Path, cargo_home: Option<&Path>) -> bool {
    let in_file = |file: PathBuf| {
        fs::read_to_string(file).is_ok_and(|text| text.lines().any(sets_wrapper))
    };
    let mut args = cargo_args.iter().take_while(|a| *a != "--");
    while let Some(arg) = args.next() {
        let value = match arg.strip_prefix("--config") {
            Some("") => args.next().map(String::as_str),
            Some(rest) => rest.strip_prefix('='),
            None => None,
        };
        if value.is_some_and(|v| sets_wrapper(v) || in_file(cwd.join(v))) {
            return true;
        }
    }
    let dirs = cwd.ancestors().map(|dir| dir.join(".cargo"));
    dirs.chain(cargo_home.map(Path::to_path_buf))
        .any(|dir| in_file(dir.join("config.toml")) || in_file(dir.join("config")))
}

/// The [`san_sarif::Target::kind`] of the unit a `compiler-artifact` message is
/// about.
fn target_kind(msg: &serde_json::Value) -> &'static str {
    let is = |key: &str, kind: &str| {
        let kinds = msg["target"][key].as_array();
        kinds.is_some_and(|kinds| kinds.iter().any(|k| k == kind))
    };
    let test = msg["profile"]["test"] == true;
    if is("kind", "test") || is("kind", "bench") {
        "lib test"
    } else if is("crate_types", "bin") {
        if test && !is("kind", "custom-build") { "bin test" } else { "bin" }
    } else if test {
        "lib test"
    } else if is("crate_types", "proc-macro") {
        "proc-macro"
    } else {
        "lib"
    }
}

/// Git-tracked files under `root` (relative, forward slashes), if `root` is
/// inside a git work tree.
fn git_tracked_files(root: &Path) -> Option<Vec<String>> {
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["ls-files", "-z", "--full-name", "--recurse-submodules"])
        .stderr(process::Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(parse_ls_files(&out.stdout))
}

/// Split `git ls-files -z` output. Each name is converted on its own (lossy,
/// like the paths it is compared against), so one non-UTF-8 file name
/// cannot discard the whole list.
fn parse_ls_files(stdout: &[u8]) -> Vec<String> {
    stdout
        .split(|&b| b == 0)
        .filter(|p| !p.is_empty())
        .map(|p| String::from_utf8_lossy(p).into_owned())
        .collect()
}

/// Cargo's target directory for this invocation: `--target-dir` if given,
/// otherwise what `cargo metadata` reports (which honours
/// `CARGO_TARGET_DIR` and `build.target-dir`). Build scripts write generated
/// code there, so it is excluded from the repository in SARIF output.
fn target_dir(cargo_args: &[String]) -> Option<PathBuf> {
    if let Some(dir) = cargo_flag(cargo_args, "--target-dir") {
        let dir = PathBuf::from(dir);
        return Some(if dir.is_absolute() {
            dir
        } else {
            env::current_dir().ok()?.join(dir)
        });
    }
    cargo_metadata(cargo_args)?.target_dir
}

fn command_stdout(cmd: &mut Command) -> Option<String> {
    let out = cmd.stderr(process::Stdio::null()).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8(out.stdout).ok()?.trim().to_string();
    (!s.is_empty()).then_some(s)
}

/// Directory SARIF artifact paths are made relative to: the git repository
/// containing the analyzed workspace (what GitHub code scanning expects),
/// falling back to the cargo workspace root, then the current directory.
fn source_root(cargo_args: &[String]) -> PathBuf {
    let mut locate = Command::new("cargo");
    locate.args(["locate-project", "--workspace", "--message-format", "plain"]);
    if let Some(mp) = manifest_path(cargo_args) {
        locate.args(["--manifest-path", mp]);
    }
    let workspace = command_stdout(&mut locate)
        .and_then(|manifest| PathBuf::from(manifest).parent().map(Path::to_path_buf))
        .or_else(|| env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."));
    command_stdout(
        Command::new("git")
            .arg("-C")
            .arg(&workspace)
            .args(["rev-parse", "--show-toplevel"]),
    )
    .map(PathBuf::from)
    .unwrap_or(workspace)
}

/// Create a new, private directory for san-driver's per-crate findings.
///
/// The directory is created here (never by the driver) with `create_dir`,
/// which fails if the path already exists, and is owner-only on Unix, so on
/// a shared temp dir another user cannot pre-create it or plant findings.
fn create_findings_dir() -> std::io::Result<PathBuf> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    let base = env::temp_dir();
    let mut last_err = None;
    for attempt in 0..100u32 {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        let dir = base.join(format!("san-sarif-{}-{nanos}-{attempt}", process::id()));
        match builder.create(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => last_err = Some(e),
            Err(e) => return Err(e),
        }
    }
    Err(last_err.unwrap_or_else(|| std::io::Error::other("no free directory name")))
}

/// Removes the findings directory when dropped, so it does not linger in the
/// temp dir after an error or panic. (A process killed outright still leaves
/// it behind; it only ever holds finding records.)
struct FindingsDir(PathBuf);

impl Drop for FindingsDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Stems of record files written under a different environment than
/// `expected` (or without a readable stamp), deduplicated.
fn tampered_record_files(
    files: &[san_sarif::RecordFile],
    expected: &san_sarif::EnvStamp,
) -> Vec<String> {
    let mut stems: Vec<String> = files
        .iter()
        .filter(|f| f.env.as_ref() != Some(expected))
        .map(|f| format!("`{}`", f.stem))
        .collect();
    stems.dedup();
    stems
}

/// The findings in `dir`, with the kinds of `units` if cargo listed them.
fn read_targets(dir: &Path, units: Option<&Units>) -> std::io::Result<Vec<san_sarif::Target>> {
    let mut targets = san_sarif::collect_records(dir)?;
    if let Some(units) = units {
        units.set_kinds(&mut targets);
    }
    Ok(targets)
}

fn write_sarif(
    findings_dir: &Path,
    out: &Path,
    scope: &san_sarif::SourceScope,
    info: &san_sarif::RunInfo,
    units: Option<&Units>,
) -> Result<san_sarif::Summary, String> {
    let records = read_targets(findings_dir, units).map_err(|e| {
        format!(
            "failed to read findings from {}: {e}",
            findings_dir.display()
        )
    })?;
    if let Some(parent) = out.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }
    let mut file =
        fs::File::create(out).map_err(|e| format!("failed to create {}: {e}", out.display()))?;
    san_sarif::write_sarif(&mut file, &records, scope, info)
        .map_err(|e| format!("failed to write {}: {e}", out.display()))
}

/// After a failed write, remove `out` so that an earlier run's log, or part of
/// this one, is not taken for this run's. The baseline is left alone.
fn discard_stale_log(out: &Path, baseline: Option<&Path>) {
    if !fs::metadata(out).is_ok_and(|m| m.is_file()) {
        return;
    }
    let same = |b: &Path| matches!((fs::canonicalize(b), fs::canonicalize(out)), (Ok(a), Ok(b)) if a == b);
    if baseline.is_some_and(same) {
        eprintln!("error: {} is the baseline and was not updated", out.display());
    } else if let Err(e) = fs::remove_file(out) {
        eprintln!("error: {} is out of date and could not be removed: {e}", out.display());
    }
}

fn main() {
    let mut args: Vec<String> = env::args().collect();

    // When invoked via `cargo san`, cargo prepends the subcommand name as
    // argv[1]. Strip it so the rest are plain cargo-check args.
    if args.get(1).is_some_and(|a| a == "san") {
        args.remove(1);
    }
    let args = parse_args(&args[1..]).unwrap_or_else(|e| {
        eprintln!("error: {e}\n\n{USAGE}");
        process::exit(2);
    });
    if args.help {
        println!("{USAGE}");
        return;
    }
    // Run in a helper so the findings-dir guard is dropped before exiting.
    let code = run(&args);
    process::exit(code);
}

fn run(args: &Args) -> i32 {
    let driver = find_san_driver().unwrap_or_else(|| {
        eprintln!("error: san-driver not found next to cargo-san or on PATH");
        process::exit(1);
    });
    if let Some(deps) = &args.deps {
        return deps::run(&args.cargo, args.sarif.as_deref(), deps, &driver);
    }

    // Read before anything is written: `--sarif` may name the same file.
    let baseline = args.baseline.as_deref().map(baseline::Baseline::read);

    // For SARIF, san-driver drops per-crate findings into a fresh directory.
    // The directory name is tracked in each crate's dep-info, so a new one
    // also forces cargo to re-analyze every workspace crate. The repository
    // root (minus cargo's target dir) lets the driver prefer macro call
    // sites inside the repository.
    let mut sarif_env: Vec<(&str, std::ffi::OsString)> = Vec::new();
    let sarif = match &args.sarif {
        Some(out) => {
            let dir = match create_findings_dir() {
                Ok(dir) => FindingsDir(dir),
                Err(e) => {
                    eprintln!("error: failed to create a temporary findings directory: {e}");
                    return 1;
                }
            };
            let root = source_root(&args.cargo);
            // Cargo's target dir is excluded only together with the list of
            // git-tracked files, which are never excluded. Without that list
            // (not a git checkout, git failed) nothing is excluded: fail
            // closed rather than let a repo-chosen target dir hide sources.
            let tracked = git_tracked_files(&root);
            let target = match tracked {
                Some(_) => target_dir(&args.cargo),
                None => {
                    eprintln!(
                        "san: {} is not a git checkout; keeping findings in cargo's target \
                         directory in the SARIF log",
                        root.display()
                    );
                    None
                }
            };
            sarif_env.push((san_sarif::FINDINGS_DIR_ENV, dir.0.clone().into_os_string()));
            sarif_env.push((san_sarif::ROOT_ENV, root.clone().into_os_string()));
            if let Some(list) = target.as_ref().and_then(|t| env::join_paths([t]).ok()) {
                sarif_env.push((san_sarif::EXCLUDE_ENV, list));
            }
            Some((out, dir, root, target.zip(tracked)))
        }
        None => None,
    };

    // Completeness check: with JSON messages, learn which workspace crates
    // cargo compiled, so a crate that left no findings record (the driver
    // wrote elsewhere, e.g. the repo's `.cargo/config.toml` `[env]` redirected
    // SAN_SARIF_DIR, or it was lost) fails the run instead of silently
    // producing a log without its findings. Rendered diagnostics still go to
    // stderr. Skipped if the user chose their own --message-format.
    let check_units = sarif.is_some() && !message_format_given(&args.cargo);
    let members = if check_units {
        cargo_metadata(&args.cargo).map(|m| m.members)
    } else {
        None
    };
    let mut cargo_args = args.cargo.clone();
    if check_units {
        // `--message-format` must come before a `--` separator.
        let pos = cargo_args
            .iter()
            .position(|a| a == "--")
            .unwrap_or(cargo_args.len());
        cargo_args.insert(pos, "--message-format=json-render-diagnostics".into());
    }

    let mut cmd = Command::new("cargo");
    cmd.arg("check")
        .env("RUSTC_WORKSPACE_WRAPPER", &driver);
    for var in [
        san_sarif::FINDINGS_DIR_ENV,
        san_sarif::ROOT_ENV,
        san_sarif::EXCLUDE_ENV,
        san_sarif::UNRESOLVED_ENV,
        san_sarif::QUIET_ENV,
        // Would switch the driver to dependency mode.
        san_sarif::deps::SELECT_ENV,
        san_sarif::PRINT_ENV,
    ] {
        cmd.env_remove(var);
    }
    // The repository can add variables and change their values, but not remove
    // these, so they overrule whatever it sets.
    cmd.env(san_sarif::WORKSPACE_ENV, "1");
    if args.baseline.is_none() {
        cmd.env(san_sarif::PRINT_ENV, "1");
    }
    // Only the caller's environment names a `rustc-wrapper`, which runs in front
    // of the driver; empty means none.
    if env::var_os("RUSTC_WRAPPER").is_none() {
        let wrapper = env::var_os("CARGO_BUILD_RUSTC_WRAPPER");
        let cargo_home = env::var_os("CARGO_HOME")
            .map(PathBuf::from)
            .or_else(|| env::var_os("HOME").map(|home| Path::new(&home).join(".cargo")));
        if wrapper.is_none()
            && env::current_dir()
                .is_ok_and(|cwd| wrapper_configured(&args.cargo, &cwd, cargo_home.as_deref()))
        {
            eprintln!(
                "san: the `rustc-wrapper` in the Cargo configuration is not used; to keep it, \
                 set RUSTC_WRAPPER or CARGO_BUILD_RUSTC_WRAPPER"
            );
        }
        cmd.env("RUSTC_WRAPPER", wrapper.unwrap_or_default());
    }
    if args.unresolved {
        cmd.env(san_sarif::UNRESOLVED_ENV, "1");
    }
    if args.baseline.is_some() {
        cmd.env(san_sarif::QUIET_ENV, "1");
    }
    cmd.envs(sarif_env.iter().cloned());
    // The repository's `[env]` table must not set the variables this run does
    // not: one could silence the output or turn the analysis off.
    let unused = [
        (san_sarif::FINDINGS_DIR_ENV, args.sarif.is_none()),
        (san_sarif::ROOT_ENV, args.sarif.is_none()),
        // Not set outside a git checkout either.
        (san_sarif::EXCLUDE_ENV, !sarif_env.iter().any(|(k, _)| *k == san_sarif::EXCLUDE_ENV)),
        (san_sarif::UNRESOLVED_ENV, !args.unresolved),
        (san_sarif::QUIET_ENV, args.baseline.is_none()),
        (san_sarif::deps::SELECT_ENV, true),
    ];
    cargo_args_with_empty_env(&mut cargo_args, unused.iter().filter(|u| u.1).map(|u| u.0));
    cmd.args(&cargo_args);

    let mut units = Units::default();
    let status = if check_units {
        cmd.stdout(Stdio::piped());
        let mut child = match cmd.spawn() {
            Ok(child) => child,
            Err(e) => {
                eprintln!("error: failed to run cargo: {e}");
                return 1;
            }
        };
        let empty = HashSet::new();
        let stdout = child.stdout.take().expect("piped stdout");
        let mut out = std::io::stdout().lock();
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            if !units.observe(&line, members.as_ref().unwrap_or(&empty)) {
                let _ = writeln!(out, "{line}");
            }
        }
        child.wait()
    } else {
        cmd.status()
    };
    let status = match status {
        Ok(status) => status,
        Err(e) => {
            eprintln!("error: failed to run cargo: {e}");
            return 1;
        }
    };
    let mut code = status.code().unwrap_or(1);
    let mut log_failed = false;

    if let Some((out, dir, root, target)) = &sarif {
        // Built after cargo ran, so the target dir exists and canonicalizes.
        let mut scope = san_sarif::SourceScope::new(root);
        if let Some((target, tracked)) = target {
            scope = scope.exclude(target).keep_tracked(tracked.iter().cloned());
        }
        let mut info = san_sarif::RunInfo::default();
        if !status.success() {
            let problem = "`cargo check` failed, so not every crate was analyzed";
            info.execution_successful = false;
            info.notifications
                .push((san_sarif::Level::Error, problem.to_string()));
        }
        if check_units {
            let expected_env = {
                let get = |k: &str| {
                    sarif_env
                        .iter()
                        .find(|(name, _)| *name == k)
                        .map(|(_, v)| v.as_os_str())
                };
                san_sarif::EnvStamp::new(
                    get(san_sarif::FINDINGS_DIR_ENV),
                    get(san_sarif::ROOT_ENV),
                    get(san_sarif::EXCLUDE_ENV),
                )
            };
            let problem = match (&members, san_sarif::list_record_files(&dir.0)) {
                (None, _) => Some(
                    "could not read the workspace members from `cargo metadata`, so \
                     the analysis could not be checked for completeness"
                        .to_string(),
                ),
                (_, Err(e)) => Some(format!("could not read the findings directory: {e}")),
                (Some(_), Ok(files)) => {
                    let tampered = tampered_record_files(&files, &expected_env);
                    let mut found = HashMap::new();
                    for f in &files {
                        *found.entry(f.stem.clone()).or_insert(0) += 1;
                    }
                    let missing = units.missing(&found);
                    if !tampered.is_empty() {
                        Some(format!(
                            "san-driver saw different SAN_SARIF_* settings than cargo san set \
                             for {}: the analyzed repository's .cargo/config.toml ([env] with \
                             force = true) or build environment overrides them, so this log \
                             cannot be trusted",
                            tampered.join(", ")
                        ))
                    } else if missing.is_empty() {
                        match read_targets(&dir.0, Some(&units)) {
                            Ok(targets) => unlisted_problem(&targets),
                            Err(e) => Some(format!("could not read the findings: {e}")),
                        }
                    } else {
                        let list: Vec<_> = missing
                            .iter()
                            .map(|(stem, want, got)| format!("`{stem}` ({got} of {want})"))
                            .collect();
                        Some(format!(
                            "{} workspace crate(s) were compiled but left no san findings record: \
                             {}. Their findings are missing from this log. Check the analyzed \
                             repository's .cargo/config.toml ([env] SAN_SARIF_DIR) and build \
                             scripts.{}",
                            missing.len(),
                            list.join(", "),
                            if units.fresh.is_empty() {
                                String::new()
                            } else {
                                format!(" Reused from cache: {}.", units.fresh.join(", "))
                            }
                        ))
                    }
                }
            };
            if let Some(problem) = problem {
                eprintln!("error: {problem}");
                info.execution_successful = false;
                info.notifications.push((san_sarif::Level::Error, problem));
                if code == 0 {
                    code = 1;
                }
            }
            // Nothing analyzed is nothing found, which must not pass the gate.
            if args.fail_on_new && units.checked.iter().all(|t| t == "build script") {
                let problem = "no target of the workspace was analyzed";
                eprintln!("error: {problem}");
                info.execution_successful = false;
                info.notifications
                    .push((san_sarif::Level::Error, problem.to_string()));
            }
        } else {
            let note = "san could not check that every workspace crate was analyzed because \
                        --message-format was given";
            eprintln!("warning: {note}");
            info.notifications
                .push((san_sarif::Level::Warning, note.to_string()));
        }
        let listed = check_units.then_some(&units);
        match write_sarif(&dir.0, out, &scope, &info, listed) {
            Ok(summary) => {
                eprintln!(
                    "san: wrote {} finding(s) to {}",
                    summary.written,
                    out.display()
                );
                if summary.omitted > 0 {
                    eprintln!(
                        "san: left {} finding(s) out of the SARIF log: their files are \
                         outside {} or in cargo's target directory ({})",
                        summary.omitted,
                        root.display(),
                        if baseline.is_some() {
                            "they are compared with the baseline below"
                        } else {
                            "they are still printed above"
                        }
                    );
                }
            }
            Err(e) => {
                eprintln!("error: {e}");
                log_failed = true;
                discard_stale_log(out, args.baseline.as_deref());
                info.execution_successful = false;
                info.notifications.push((san_sarif::Level::Error, e));
                if code == 0 {
                    code = 1;
                }
            }
        }
        if let Some(baseline) = &baseline {
            let mut incomplete: Vec<String> = info
                .notifications
                .iter()
                .map(|(_, text)| text.clone())
                .collect();
            let targets = read_targets(&dir.0, listed).unwrap_or_else(|e| {
                incomplete.push(format!("could not read the findings: {e}"));
                Vec::new()
            });
            baseline::report(baseline, &targets, &scope, &units.checked, &incomplete);
            if args.fail_on_new {
                let complete = incomplete.is_empty() && baseline.was_read();
                let (code, why) = gate(complete, baseline.new_high_confidence(&targets));
                eprintln!("san: {why}");
                return code;
            }
            // Reporting only: neither findings nor an incomplete scan fail.
            // A log that was asked for and not written does.
            return i32::from(log_failed);
        }
    }
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|a| a.to_string()).collect()
    }

    #[test]
    fn plain_args_are_forwarded() {
        let a = parse_args(&s(&["--all-targets", "-p", "foo"])).unwrap();
        assert_eq!(
            a,
            Args {
                sarif: None,
                unresolved: false,
                baseline: None,
                fail_on_new: false,
                deps: None,
                help: false,
                cargo: s(&["--all-targets", "-p", "foo"])
            }
        );
    }

    #[test]
    fn fail_on_new_needs_a_baseline_and_cargos_messages() {
        let base = ["--sarif", "a", "--baseline", "b"];
        let parse = |more: &[&str]| parse_args(&s(&[&base[..], more].concat()));
        let a = parse(&["--fail-on-new", "--workspace"]).unwrap();
        assert!(a.fail_on_new);
        assert_eq!(a.cargo, s(&["--workspace"]));
        assert!(!parse(&[]).unwrap().fail_on_new);
        assert!(parse(&["--", "--fail-on-new"]).is_err());
        for typo in ["--fail-on-nwe", "--fail_on_new", "-fail-on-new", "--fial-on-new", "--fail"] {
            assert!(parse(&[typo]).is_err(), "{typo}");
            assert!(parse_args(&s(&[typo])).is_err(), "{typo}");
            assert!(parse(&["--", typo]).is_err(), "{typo}");
        }
        // Names that only mention it belong to cargo.
        assert!(parse(&["-p", "failpoints", "--features=failpoints"]).is_ok());
        let same = ["--sarif", "Cargo.toml", "--baseline", "./Cargo.toml"];
        assert!(parse_args(&s(&same)).is_ok());
        assert!(parse_args(&s(&[&same[..], &["--fail-on-new"]].concat())).is_err());
        assert!(parse(&["--fail-on-new=true"]).is_err());
        assert!(parse(&["--fail-on-new", "--message-format=short"]).is_err());
        assert!(parse(&["--fail-on-new", "--message-format", "json"]).is_err());
        assert!(parse_args(&s(&["--fail-on-new"])).is_err());
        assert!(parse_args(&s(&["--sarif", "a", "--fail-on-new"])).is_err());
    }

    #[test]
    fn the_gate_tells_new_findings_from_an_incomplete_scan() {
        assert_eq!(gate(true, 0).0, 0);
        assert_eq!(gate(true, 2).0, EXIT_NEW_FINDINGS);
        assert_eq!(gate(false, 0).0, EXIT_INCOMPLETE);
        assert_eq!(gate(false, 2).0, EXIT_INCOMPLETE);
    }

    #[test]
    fn sarif_flag_is_consumed_in_both_forms() {
        let a = parse_args(&s(&["--sarif", "out/san.sarif", "--workspace"])).unwrap();
        assert_eq!(a.sarif, Some(PathBuf::from("out/san.sarif")));
        assert_eq!(a.cargo, s(&["--workspace"]));

        let a = parse_args(&s(&["-p", "x", "--sarif=san.sarif"])).unwrap();
        assert_eq!(a.sarif, Some(PathBuf::from("san.sarif")));
        assert_eq!(a.cargo, s(&["-p", "x"]));
    }

    #[test]
    fn unresolved_flag_is_consumed_and_excludes_deps() {
        let a = parse_args(&s(&["--unresolved", "--workspace"])).unwrap();
        assert!(a.unresolved);
        assert_eq!(a.cargo, s(&["--workspace"]));
        assert!(parse_args(&s(&["--unresolved", "--deps"])).is_err());
        assert!(!parse_args(&s(&["--", "--unresolved"])).unwrap().unresolved);
    }

    #[test]
    fn sarif_flag_requires_a_value() {
        assert!(parse_args(&s(&["--sarif"])).is_err());
        assert!(parse_args(&s(&["--sarif="])).is_err());
        // The next flag is not taken as the file name.
        assert!(parse_args(&s(&["--sarif", "--all-targets"])).is_err());
        assert!(parse_args(&s(&["--sarif", "--help"])).is_err());
        assert!(parse_args(&s(&["--sarif=-x"])).is_err());
        let a = parse_args(&s(&["--sarif", "./-odd.sarif"])).unwrap();
        assert_eq!(a.sarif, Some(PathBuf::from("./-odd.sarif")));
    }

    #[test]
    fn args_after_double_dash_are_untouched() {
        let a = parse_args(&s(&["--", "--sarif", "x"])).unwrap();
        assert_eq!(a.sarif, None);
        assert_eq!(a.cargo, s(&["--", "--sarif", "x"]));
    }

    #[test]
    fn help_is_detected() {
        let a = parse_args(&s(&["--help"])).unwrap();
        assert!(a.help);
        assert_eq!(a.cargo, s(&["--help"]));
    }

    #[test]
    fn manifest_path_is_found() {
        assert_eq!(
            manifest_path(&s(&["--manifest-path", "a/Cargo.toml"])),
            Some("a/Cargo.toml")
        );
        assert_eq!(
            manifest_path(&s(&["--manifest-path=b/Cargo.toml"])),
            Some("b/Cargo.toml")
        );
        assert_eq!(manifest_path(&s(&["--", "--manifest-path", "c"])), None);
        assert_eq!(manifest_path(&s(&["-p", "x"])), None);
        // A flag that merely starts with the same text is not a match.
        assert_eq!(manifest_path(&s(&["--manifest-pathX=d"])), None);
        assert_eq!(
            cargo_flag(&s(&["--target-dir", "t"]), "--target-dir"),
            Some("t")
        );
    }

    #[test]
    fn ls_files_output_survives_non_utf8_names() {
        let out = b"src/lib.rs\0bad\xffname.rs\0src/main.rs\0";
        let files = parse_ls_files(out);
        assert_eq!(files.len(), 3);
        assert_eq!(files[0], "src/lib.rs");
        assert_eq!(files[2], "src/main.rs");
        assert!(parse_ls_files(b"").is_empty());
    }

    #[test]
    fn metadata_reads_top_level_keys_only() {
        // Package metadata comes first and can contain the same keys.
        let json = r#"{"packages":[{"name":"x","metadata":{"target_directory":"/",
            "workspace_members":["evil"]}}],
            "workspace_members":["path+file:///repo#x@0.1.0"],
            "target_directory":"/repo/target","version":1}"#;
        let m = parse_metadata(json).unwrap();
        assert_eq!(m.target_dir, Some(PathBuf::from("/repo/target")));
        assert_eq!(
            m.members,
            HashSet::from(["path+file:///repo#x@0.1.0".to_string()])
        );
        assert_eq!(parse_metadata(r#"{"packages":[]}"#), None);
        assert_eq!(parse_metadata("not json"), None);
    }

    #[test]
    fn record_files_with_other_env_are_flagged() {
        use san_sarif::{EnvStamp, RecordFile};
        use std::ffi::OsStr;
        let good = EnvStamp::new(Some(OsStr::new("/tmp/d")), Some(OsStr::new("/repo")), None);
        let forced = EnvStamp::new(
            Some(OsStr::new("/tmp/d")),
            Some(OsStr::new("/repo")),
            Some(OsStr::new("/repo/src")),
        );
        let file = |stem: &str, env: Option<&EnvStamp>| RecordFile {
            stem: stem.into(),
            env: env.cloned(),
        };
        let files = [
            file("a", Some(&good)),
            file("b", Some(&forced)),
            file("b", Some(&forced)),
            file("c", None),
        ];
        assert_eq!(tampered_record_files(&files, &good), ["`b`", "`c`"]);
        assert!(tampered_record_files(&files[..1], &good).is_empty());
    }

    #[test]
    fn a_configured_wrapper_is_noticed() {
        for line in ["rustc-wrapper = \"sccache\"", "build.rustc-wrapper='w'"] {
            assert!(sets_wrapper(line), "{line}");
        }
        for line in ["rustc-wrapper = \"\"", "# rustc-wrapper = 'w'", "rustc-workspace-wrapper = 'w'"] {
            assert!(!sets_wrapper(line), "{line}");
        }
        let nowhere = Path::new("/no/such/dir");
        let config = s(&["--config", "build.rustc-wrapper='w'"]);
        assert!(wrapper_configured(&config, nowhere, None));
        assert!(!wrapper_configured(&s(&["--all-targets"]), nowhere, None));
    }

    #[test]
    fn units_are_counted_for_workspace_members_only() {
        let members = HashSet::from(["ws#my-app@0.1.0".to_string()]);
        let mut units = Units::default();
        let artifact = |pkg: &str, name: &str, fresh: bool| {
            format!(
                r#"{{"reason":"compiler-artifact","package_id":"{pkg}","target":{{"name":"{name}"}},"fresh":{fresh}}}"#
            )
        };
        for line in [
            artifact("ws#my-app@0.1.0", "build-script-build", false),
            artifact("ws#my-app@0.1.0", "my_app", false),
            artifact("ws#my-app@0.1.0", "my_app", false),
            artifact("ws#my-app@0.1.0", "my-app", true),
            artifact("registry#dep@1.0.0", "dep", false),
            r#"{"reason":"build-finished","success":true}"#.to_string(),
        ] {
            assert!(units.observe(&line, &members));
        }
        assert!(!units.observe("plain text", &members));
        assert_eq!(units.expected.get("my_app"), Some(&3));
        assert_eq!(units.expected.get("build_script_build"), Some(&1));
        assert_eq!(units.expected.get("dep"), None);
        assert_eq!(units.fresh, vec!["my_app".to_string()]);

        let found = HashMap::from([
            ("my_app".to_string(), 3),
            ("build_script_build".to_string(), 1),
        ]);
        assert!(units.missing(&found).is_empty());
        let found = HashMap::from([("my_app".to_string(), 1)]);
        assert_eq!(
            units.missing(&found),
            vec![
                ("build_script_build".to_string(), 1, 0),
                ("my_app".to_string(), 3, 1)
            ]
        );
    }
}
