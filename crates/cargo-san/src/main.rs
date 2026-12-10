use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{self, Command};

const USAGE: &str = "\
Usage: cargo san [--sarif <FILE>] [CARGO CHECK OPTIONS]

Options:
    --sarif <FILE>   Also write findings as a SARIF 2.1.0 log to FILE
                     (for GitHub code scanning). Paths in the log are
                     relative to the git repository root.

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
    help: bool,
    cargo: Vec<String>,
}

fn parse_args(args: &[String]) -> Result<Args, String> {
    let mut out = Args::default();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        if arg == "--" {
            // Everything after `--` belongs to cargo untouched.
            out.cargo.push(arg.clone());
            out.cargo.extend(it.by_ref().cloned());
            break;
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
    Ok(out)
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

fn manifest_path(cargo_args: &[String]) -> Option<&str> {
    cargo_flag(cargo_args, "--manifest-path")
}

/// Top-level `target_directory` from `cargo metadata` JSON. Parsed with a
/// real JSON parser: package metadata (`[package.metadata]`) appears earlier
/// in the output and may itself contain a `target_directory` key.
fn target_dir_from_metadata(json: &str) -> Option<PathBuf> {
    let value: serde_json::Value = serde_json::from_str(json).ok()?;
    value.get("target_directory")?.as_str().map(PathBuf::from)
}

/// Git-tracked files under `root` (relative, forward slashes), if `root` is
/// inside a git work tree.
fn git_tracked_files(root: &Path) -> Option<Vec<String>> {
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["ls-files", "-z", "--full-name"])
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
    let mut metadata = Command::new("cargo");
    metadata.args(["metadata", "--format-version", "1", "--no-deps"]);
    if let Some(mp) = manifest_path(cargo_args) {
        metadata.args(["--manifest-path", mp]);
    }
    target_dir_from_metadata(&command_stdout(&mut metadata)?)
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

fn write_sarif(
    findings_dir: &Path,
    out: &Path,
    scope: &san_sarif::SourceScope,
) -> Result<san_sarif::Summary, String> {
    let records = san_sarif::collect_records(findings_dir).map_err(|e| {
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
    san_sarif::write_sarif(&mut file, &records, scope)
        .map_err(|e| format!("failed to write {}: {e}", out.display()))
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

    let mut cmd = Command::new("cargo");
    cmd.arg("check")
        .args(&args.cargo)
        .env("RUSTC_WORKSPACE_WRAPPER", &driver);

    // For SARIF, san-driver drops per-crate findings into a fresh directory.
    // The directory name is tracked in each crate's dep-info, so a new one
    // also forces cargo to re-analyze every workspace crate. The repository
    // root (minus cargo's target dir) lets the driver prefer macro call
    // sites inside the repository.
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
            cmd.env(san_sarif::FINDINGS_DIR_ENV, &dir.0)
                .env(san_sarif::ROOT_ENV, &root);
            match target.as_ref().and_then(|t| env::join_paths([t]).ok()) {
                Some(list) => cmd.env(san_sarif::EXCLUDE_ENV, list),
                None => cmd.env_remove(san_sarif::EXCLUDE_ENV),
            };
            Some((out, dir, root, target.zip(tracked)))
        }
        None => {
            cmd.env_remove(san_sarif::FINDINGS_DIR_ENV)
                .env_remove(san_sarif::ROOT_ENV)
                .env_remove(san_sarif::EXCLUDE_ENV);
            None
        }
    };

    let status = match cmd.status() {
        Ok(status) => status,
        Err(e) => {
            eprintln!("error: failed to run cargo: {e}");
            return 1;
        }
    };
    let mut code = status.code().unwrap_or(1);

    if let Some((out, dir, root, target)) = &sarif {
        // Built after cargo ran, so the target dir exists and canonicalizes.
        let mut scope = san_sarif::SourceScope::new(root);
        if let Some((target, tracked)) = target {
            scope = scope.exclude(target).keep_tracked(tracked.iter().cloned());
        }
        match write_sarif(&dir.0, out, &scope) {
            Ok(summary) => {
                eprintln!(
                    "san: wrote {} finding(s) to {}",
                    summary.written,
                    out.display()
                );
                if summary.omitted > 0 {
                    eprintln!(
                        "san: left {} finding(s) out of the SARIF log: their files are \
                         outside {} or in cargo's target directory (they are still printed above)",
                        summary.omitted,
                        root.display()
                    );
                }
            }
            Err(e) => {
                eprintln!("error: {e}");
                if code == 0 {
                    code = 1;
                }
            }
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
                help: false,
                cargo: s(&["--all-targets", "-p", "foo"])
            }
        );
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
    fn metadata_target_dir_is_the_top_level_key() {
        // Package metadata comes first and can contain the same key.
        let json = r#"{"packages":[{"name":"x","metadata":{"target_directory":"/"}}],
            "target_directory":"/repo/target","version":1}"#;
        assert_eq!(
            target_dir_from_metadata(json),
            Some(PathBuf::from("/repo/target"))
        );
        assert_eq!(target_dir_from_metadata(r#"{"packages":[]}"#), None);
        assert_eq!(target_dir_from_metadata("not json"), None);
    }
}
