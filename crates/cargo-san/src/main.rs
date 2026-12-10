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
        if arg == "--sarif" {
            let path = it.next().ok_or("`--sarif` requires a file path")?;
            out.sarif = Some(PathBuf::from(path));
        } else if let Some(path) = arg.strip_prefix("--sarif=") {
            if path.is_empty() {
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

/// `--manifest-path` value among the forwarded cargo arguments, if any.
fn manifest_path(cargo_args: &[String]) -> Option<&str> {
    let mut it = cargo_args.iter();
    while let Some(a) = it.next() {
        if a == "--" {
            break;
        }
        if a == "--manifest-path" {
            return it.next().map(String::as_str);
        }
        if let Some(p) = a.strip_prefix("--manifest-path=") {
            return Some(p);
        }
    }
    None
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

fn write_sarif(findings_dir: &Path, out: &Path, root: &Path) -> Result<san_sarif::Summary, String> {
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
    san_sarif::write_sarif(&mut file, &records, root)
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
    // root lets the driver prefer macro call sites inside the repository.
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
            cmd.env(san_sarif::FINDINGS_DIR_ENV, &dir.0)
                .env(san_sarif::ROOT_ENV, &root);
            Some((out, dir, root))
        }
        None => {
            cmd.env_remove(san_sarif::FINDINGS_DIR_ENV)
                .env_remove(san_sarif::ROOT_ENV);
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

    if let Some((out, dir, root)) = &sarif {
        match write_sarif(&dir.0, out, root) {
            Ok(summary) => {
                eprintln!(
                    "san: wrote {} finding(s) to {}",
                    summary.written,
                    out.display()
                );
                if summary.omitted > 0 {
                    eprintln!(
                        "san: left {} finding(s) in files outside {} out of the SARIF log \
                         (they are still printed above)",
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
    }
}
