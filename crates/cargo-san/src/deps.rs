//! `cargo san --deps`: audit the `unsafe` code in a project's dependencies.
//!
//! 1. `cargo metadata` (with the caller's environment, so private registries
//!    and git credentials work) resolves the dependency graph and downloads
//!    every package. It runs no third-party code.
//! 2. The selected dependencies are written to a selection file that
//!    `san-driver` reads (see `san_sarif::deps`). The build then runs through
//!    the driver as `RUSTC_WRAPPER`, so dependencies reach it too; it
//!    analyzes the selected packages and hands every other crate to the real
//!    rustc. The build runs `--offline`, in a separate target directory, with
//!    an environment reduced to an allowlist: it executes third-party build
//!    scripts and proc macros, which must not see the caller's secrets.
//! 3. Each analyzed package's unsafe usage is counted with cargo-geiger's
//!    scanner (the `geiger` crate) over the source files the compiler
//!    actually read (from the dep-info files), the same way `cargo geiger`
//!    counts "used" code.
//! 4. Packages are ranked by san's findings, then geiger's unsafe counts, and
//!    printed as a table plus a per-dependency list of findings; `--sarif`
//!    writes a separate log whose locations are relative to each package.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::ffi::OsString;
use std::fs;
use std::io::{BufRead, BufReader, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use san_sarif::{Level, Record};
use serde_json::{Value, json};

use crate::{FindingsDir, cargo_flag, create_findings_dir};

/// Options of dependency mode.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DepsArgs {
    /// Only direct dependencies of the workspace members.
    pub direct: bool,
    /// Only these packages (`NAME` or `NAME@VERSION`).
    pub only: Vec<String>,
    /// Extra environment variables to pass through to the build.
    pub keep_env: Vec<String>,
}

// ---------------------------------------------------------------------------
// Dependency graph (`cargo metadata`)
// ---------------------------------------------------------------------------

/// How a dependency is used, from most to least relevant to the shipped
/// program.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// Linked into the workspace's libraries and binaries.
    Normal,
    /// Runs only at build time: a build-dependency, a proc macro, or a
    /// dependency of one of those.
    Build,
    /// Only used by tests, examples and benchmarks (dev-dependencies).
    Dev,
}

impl Kind {
    fn as_str(self) -> &'static str {
        match self {
            Kind::Normal => "normal",
            Kind::Build => "build",
            Kind::Dev => "dev",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package {
    pub id: String,
    pub name: String,
    pub version: String,
    /// `None` for path dependencies.
    pub source: Option<String>,
    pub manifest_dir: PathBuf,
    /// The library target is a proc macro.
    pub proc_macro: bool,
}

impl Package {
    fn label(&self) -> String {
        format!("{}@{}", self.name, self.version)
    }
}

#[derive(Debug, Default)]
pub struct Graph {
    pub packages: Vec<Package>,
    pub members: HashSet<String>,
    /// Package id → its dependencies with the dependency kinds of the edge.
    pub edges: HashMap<String, Vec<(String, BTreeSet<Kind>)>>,
    pub target_dir: Option<PathBuf>,
    pub workspace_root: Option<PathBuf>,
}

impl Graph {
    fn package(&self, id: &str) -> Option<&Package> {
        self.packages.iter().find(|p| p.id == id)
    }
}

/// Parse `cargo metadata --format-version 1` (with dependencies). Reads
/// top-level keys only, like `crate::parse_metadata`.
pub fn parse_graph(json: &str) -> Result<Graph, String> {
    let v: Value = serde_json::from_str(json).map_err(|e| format!("invalid JSON: {e}"))?;
    let str_of = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).map(str::to_string);
    let mut g = Graph {
        target_dir: str_of(&v, "target_directory").map(PathBuf::from),
        workspace_root: str_of(&v, "workspace_root").map(PathBuf::from),
        ..Graph::default()
    };
    for p in v["packages"].as_array().ok_or("no `packages`")? {
        let (Some(id), Some(name), Some(version), Some(manifest)) = (
            str_of(p, "id"),
            str_of(p, "name"),
            str_of(p, "version"),
            str_of(p, "manifest_path"),
        ) else {
            continue;
        };
        let proc_macro = p["targets"].as_array().is_some_and(|ts| {
            ts.iter().any(|t| {
                t["kind"]
                    .as_array()
                    .is_some_and(|k| k.iter().any(|k| k == "proc-macro"))
            })
        });
        g.packages.push(Package {
            id,
            name,
            version,
            source: str_of(p, "source"),
            manifest_dir: Path::new(&manifest)
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_default(),
            proc_macro,
        });
    }
    g.members = v["workspace_members"]
        .as_array()
        .ok_or("no `workspace_members`")?
        .iter()
        .filter_map(|m| m.as_str().map(str::to_string))
        .collect();
    let nodes = v["resolve"]["nodes"]
        .as_array()
        .ok_or("no `resolve` graph (was --no-deps used?)")?;
    for node in nodes {
        let Some(id) = str_of(node, "id") else {
            continue;
        };
        let mut deps = Vec::new();
        for d in node["deps"].as_array().into_iter().flatten() {
            let Some(pkg) = str_of(d, "pkg") else {
                continue;
            };
            let kinds: BTreeSet<Kind> = d["dep_kinds"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|k| match k["kind"].as_str() {
                    Some("build") => Kind::Build,
                    Some("dev") => Kind::Dev,
                    _ => Kind::Normal,
                })
                .collect();
            deps.push((pkg, kinds));
        }
        g.edges.insert(id, deps);
    }
    Ok(g)
}

/// The most relevant [`Kind`] of every package reachable from the workspace
/// members (members themselves included, as `Normal`).
///
/// Normal edges keep the kind, except into a proc macro (which runs at build
/// time); build edges make it `Build`; dev edges count only from workspace
/// members (cargo never builds a dependency's dev-dependencies).
pub fn classify(g: &Graph) -> HashMap<String, Kind> {
    let mut kinds: HashMap<String, Kind> = HashMap::new();
    let mut queue: VecDeque<(String, Kind)> = g
        .members
        .iter()
        .map(|m| (m.clone(), Kind::Normal))
        .collect();
    while let Some((id, kind)) = queue.pop_front() {
        if kinds.get(&id).is_some_and(|&old| old <= kind) {
            continue;
        }
        kinds.insert(id.clone(), kind);
        for (dep, edge_kinds) in g.edges.get(&id).into_iter().flatten() {
            for &edge in edge_kinds {
                let next = match edge {
                    Kind::Normal if g.package(dep).is_some_and(|p| p.proc_macro) => {
                        kind.max(Kind::Build)
                    }
                    Kind::Normal => kind,
                    Kind::Build => kind.max(Kind::Build),
                    Kind::Dev if g.members.contains(&id) => kind.max(Kind::Dev),
                    Kind::Dev => continue,
                };
                queue.push_back((dep.clone(), next));
            }
        }
    }
    kinds
}

/// The dependencies to analyze: every non-member package reachable from the
/// workspace, narrowed by `--direct` and `--dep`.
pub fn select<'g>(
    g: &'g Graph,
    kinds: &HashMap<String, Kind>,
    args: &DepsArgs,
) -> Result<Vec<&'g Package>, String> {
    let direct: HashSet<&str> = g
        .members
        .iter()
        .flat_map(|m| g.edges.get(m).into_iter().flatten())
        .map(|(dep, _)| dep.as_str())
        .collect();
    let matches = |spec: &str, p: &Package| match spec.split_once('@') {
        Some((name, version)) => p.name == name && p.version == version,
        None => p.name == spec,
    };
    for spec in &args.only {
        let hits: Vec<&Package> = g.packages.iter().filter(|p| matches(spec, p)).collect();
        if hits.is_empty() {
            return Err(format!(
                "`--dep {spec}` matches no package in the dependency graph"
            ));
        }
        if hits.iter().all(|p| g.members.contains(&p.id)) {
            return Err(format!(
                "`--dep {spec}` is a workspace member; run `cargo san` without --deps to \
                 analyze it"
            ));
        }
    }
    let used = |p: &&Package| kinds.contains_key(&p.id) && !g.members.contains(&p.id);
    let mut selected: Vec<&Package> = g
        .packages
        .iter()
        .filter(used)
        .filter(|p| !args.direct || direct.contains(p.id.as_str()))
        .filter(|p| args.only.is_empty() || args.only.iter().any(|s| matches(s, p)))
        .collect();
    // Every `--dep` must select something, like an unmatched name.
    for spec in &args.only {
        if selected.iter().any(|p| matches(spec, p)) {
            continue;
        }
        let used_anywhere = g.packages.iter().filter(used).any(|p| matches(spec, p));
        return Err(if args.direct && used_anywhere {
            format!(
                "`--dep {spec}` is not a direct dependency of a workspace member; drop \
                 --direct to analyze it"
            )
        } else {
            format!(
                "`--dep {spec}` is in the lockfile but not used by the workspace (e.g. only \
                 a dev-dependency of another dependency)"
            )
        });
    }
    selected.sort_by(|a, b| (&a.name, &a.version, &a.id).cmp(&(&b.name, &b.version, &b.id)));
    Ok(selected)
}

/// The `cargo check` arguments that also shape `cargo metadata`'s graph.
fn metadata_args(cargo_args: &[String]) -> Vec<String> {
    const WITH_VALUE: &[&str] = &["--manifest-path", "--features", "-F", "--config", "-Z"];
    const SWITCHES: &[&str] = &[
        "--all-features",
        "--no-default-features",
        "--locked",
        "--frozen",
        "--offline",
    ];
    let mut out = Vec::new();
    let mut it = cargo_args.iter();
    while let Some(a) = it.next() {
        if a == "--" {
            break;
        }
        if SWITCHES.contains(&a.as_str()) {
            out.push(a.clone());
        } else if WITH_VALUE.contains(&a.as_str()) {
            // `--` is never a value: `-F -- -Zfoo` ends the options there.
            match it.next() {
                Some(v) if v != "--" => out.extend([a.clone(), v.clone()]),
                _ => break,
            }
        } else if WITH_VALUE
            .iter()
            .any(|f| f.starts_with("--") && a.starts_with(&format!("{f}=")))
            // Attached short forms: `-Fextra`, `-Zbuild-std`.
            || ((a.starts_with("-F") || a.starts_with("-Z")) && a.len() > 2)
        {
            out.push(a.clone());
        }
    }
    out
}

/// The `cargo check` arguments `cargo clean -p` needs to find the same
/// artifacts: the manifest, the target directory, and the profile and target
/// triple directories (`clean -p` only cleans the ones it is told about).
fn clean_args(cargo_args: &[String]) -> Vec<String> {
    const WITH_VALUE: &[&str] = &["--manifest-path", "--target-dir", "--profile", "--target"];
    let mut out = Vec::new();
    let mut it = cargo_args.iter();
    while let Some(a) = it.next() {
        if a == "--" {
            break;
        }
        if a == "--release" || a == "-r" {
            out.push("--release".to_string());
        } else if WITH_VALUE.contains(&a.as_str()) {
            // `--` is never a value: `-F -- -Zfoo` ends the options there.
            match it.next() {
                Some(v) if v != "--" => out.extend([a.clone(), v.clone()]),
                _ => break,
            }
        } else if WITH_VALUE.iter().any(|f| a.starts_with(&format!("{f}="))) {
            out.push(a.clone());
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Build environment
// ---------------------------------------------------------------------------

/// Variables passed through to the dependency build. Everything else in the
/// caller's environment (tokens, cloud credentials, `SSH_AUTH_SOCK`,
/// registry tokens, proxies with passwords, ...) is withheld from the
/// third-party build scripts and proc macros the build runs.
const KEEP_ENV: &[&str] = &[
    // Process basics.
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "TMPDIR",
    "TMP",
    "TEMP",
    "LANG",
    "TERM",
    "NO_COLOR",
    // Toolchain selection (rustup) and where the nightly's libraries live.
    "CARGO_HOME",
    "RUSTUP_HOME",
    "RUSTUP_TOOLCHAIN",
    "RUSTC",
    "SYSROOT",
    "LD_LIBRARY_PATH",
    "DYLD_LIBRARY_PATH",
    "DYLD_FALLBACK_LIBRARY_PATH",
    // Build configuration.
    "RUSTFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
    "CARGO_TARGET_DIR",
    "CARGO_INCREMENTAL",
    "CC",
    "CXX",
    "AR",
    "CFLAGS",
    "CXXFLAGS",
    "PKG_CONFIG_PATH",
    "SDKROOT",
    "DEVELOPER_DIR",
    "MACOSX_DEPLOYMENT_TARGET",
    // Windows.
    "SYSTEMROOT",
    "SYSTEMDRIVE",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "PROGRAMDATA",
];

/// Prefixes of variables passed through (cargo build settings and locale;
/// none of these carry credentials). `CARGO_REGISTRIES_*`, `CARGO_REGISTRY_*`,
/// `CARGO_HTTP_*` and `CARGO_NET_*` are deliberately not among them.
const KEEP_ENV_PREFIXES: &[&str] = &["LC_", "CARGO_BUILD_", "CARGO_PROFILE_", "CARGO_TERM_"];

/// The subset of `vars` the dependency build may see: [`KEEP_ENV`],
/// [`KEEP_ENV_PREFIXES`] and the user's `--keep-env` names.
pub fn scrubbed_env(
    vars: impl IntoIterator<Item = (OsString, OsString)>,
    keep: &[String],
) -> Vec<(OsString, OsString)> {
    vars.into_iter()
        .filter(|(k, _)| {
            let Some(k) = k.to_str() else { return false };
            // Windows variable names are case-insensitive.
            let upper = k.to_ascii_uppercase();
            let k = if cfg!(windows) { upper.as_str() } else { k };
            KEEP_ENV.contains(&k)
                || KEEP_ENV_PREFIXES.iter().any(|p| k.starts_with(p))
                || keep.iter().any(|name| name == k)
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Compiled units and dep-info
// ---------------------------------------------------------------------------

/// The dep-info file rustc wrote next to a build artifact
/// (`<dir>/lib<crate>-<hash>.rmeta` → `<dir>/<crate>-<hash>.d`).
fn dep_info_path(artifact: &Path) -> Option<PathBuf> {
    let name = artifact.file_name()?.to_str()?;
    let base = name.split('.').next()?;
    let dir = artifact.parent()?;
    [base.strip_prefix("lib"), Some(base)]
        .into_iter()
        .flatten()
        .map(|b| dir.join(format!("{b}.d")))
        .find(|p| p.is_file())
}

/// Source files listed in a Makefile-style dep-info file: rustc writes a
/// `path:` rule with no prerequisites for each file the compilation read.
pub fn parse_dep_info(text: &str) -> Vec<PathBuf> {
    text.lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| l.strip_suffix(':'))
        .filter(|l| !l.is_empty() && !l.contains(": "))
        .map(|l| PathBuf::from(l.replace("\\ ", " ")))
        .collect()
}

/// What the build reported for one selected package.
#[derive(Debug, Default)]
struct Compiled {
    /// Analyzable units (lib, proc-macro; not build scripts).
    units: usize,
    fresh: usize,
    /// Source files the compiler read, from the dep-info files.
    sources: BTreeSet<PathBuf>,
}

// ---------------------------------------------------------------------------
// Unsafe counts (cargo-geiger's scanner)
// ---------------------------------------------------------------------------

/// cargo-geiger's metrics for one package, summed over the `.rs` files the
/// compiler read inside the package directory (tests excluded).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct UnsafeCounts {
    pub functions: u64,
    pub exprs: u64,
    pub impls: u64,
    pub traits: u64,
    pub methods: u64,
    /// A scanned file has `#![forbid(unsafe_code)]` (geiger's flag; for the
    /// crate root this means the whole crate forbids unsafe).
    pub forbids_unsafe: bool,
    pub files: usize,
    /// Files geiger could not read or parse.
    pub errors: usize,
}

impl UnsafeCounts {
    pub fn total(&self) -> u64 {
        self.functions + self.exprs + self.impls + self.traits + self.methods
    }

    fn add(&mut self, m: &geiger::RsFileMetrics) {
        let c = &m.counters;
        self.functions += c.functions.unsafe_;
        self.exprs += c.exprs.unsafe_;
        self.impls += c.item_impls.unsafe_;
        self.traits += c.item_traits.unsafe_;
        self.methods += c.methods.unsafe_;
    }
}

/// Count unsafe usage in `sources` that lie inside `pkg_dir`.
/// `forbids_unsafe` is taken from the crate root files in `roots`.
fn count_unsafe(sources: &BTreeSet<PathBuf>, pkg_dir: &Path, roots: &[PathBuf]) -> UnsafeCounts {
    let pkg_dir = canonical(pkg_dir);
    let mut counts = UnsafeCounts::default();
    let roots: HashSet<PathBuf> = roots.iter().map(|r| canonical(r)).collect();
    let mut seen = HashSet::new();
    let mut forbid_all = !roots.is_empty();
    for path in sources {
        let path = canonical(path);
        if path.extension().is_none_or(|e| e != "rs")
            || !path.starts_with(&pkg_dir)
            || !seen.insert(path.clone())
        {
            continue;
        }
        counts.files += 1;
        match geiger::find_unsafe_in_file(&path, geiger::IncludeTests::No) {
            Ok(m) => {
                counts.add(&m);
                if roots.contains(&path) && !m.forbids_unsafe {
                    forbid_all = false;
                }
            }
            Err(_) => counts.errors += 1,
        }
    }
    counts.forbids_unsafe = forbid_all && roots.iter().all(|r| seen.contains(r));
    counts
}

fn canonical(p: &Path) -> PathBuf {
    fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
}

// ---------------------------------------------------------------------------
// Report
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct DepReport {
    pub package: Package,
    pub kind: Kind,
    pub unsafe_counts: UnsafeCounts,
    /// Every distinct finding with how often it was made, hidden ones included.
    pub findings: Vec<(Record, usize)>,
}

impl DepReport {
    /// The findings as printed and counted: without the hidden ones, and once
    /// for what reads the same.
    fn shown(&self) -> Vec<&Record> {
        self.shown_with_ids().into_iter().map(|(r, _)| r).collect()
    }

    /// [`DepReport::shown`], each with the identifiers of what reads the same.
    fn shown_with_ids(&self) -> Vec<(&Record, BTreeSet<&str>)> {
        let mut shown: Vec<(&Record, BTreeSet<&str>)> = Vec::new();
        // The records are sorted, with the identifier after what is compared.
        for (r, _) in self.findings.iter().filter(|(r, _)| !r.hidden && !r.silent) {
            let id = Some(r.id.as_str()).filter(|id| !id.is_empty());
            match shown.last_mut() {
                Some((last, ids))
                    if san_sarif::same_code(last, r)
                        && (&last.rule_id, last.level, &last.message)
                            == (&r.rule_id, r.level, &r.message) =>
                {
                    ids.extend(id);
                }
                _ => shown.push((r, id.into_iter().collect())),
            }
        }
        shown
    }

    fn count(&self, level: Level) -> usize {
        self.shown().iter().filter(|r| r.level == level).count()
    }

    /// Path of `r` relative to the package, if it is inside it.
    fn relative(&self, r: &Record) -> Option<String> {
        let rel = canonical(&r.path)
            .strip_prefix(canonical(&self.package.manifest_dir))
            .ok()?
            .to_string_lossy()
            .replace('\\', "/");
        (!rel.is_empty()).then_some(rel)
    }
}

/// Rank: most error findings, then most findings, then most unsafe usage,
/// then name and version.
pub fn rank(reports: &mut [DepReport]) {
    reports.sort_by(|a, b| {
        let key = |r: &DepReport| {
            (
                std::cmp::Reverse(r.count(Level::Error)),
                std::cmp::Reverse(r.shown().len()),
                std::cmp::Reverse(r.unsafe_counts.total()),
            )
        };
        key(a)
            .cmp(&key(b))
            .then_with(|| a.package.name.cmp(&b.package.name))
            .then_with(|| a.package.version.cmp(&b.package.version))
    });
}

/// The summary table. Dependencies with neither unsafe code nor findings are
/// summarized on one line instead of listed.
pub fn render_table(reports: &[DepReport]) -> String {
    let header = [
        "#", "crate", "version", "kind", "unsafe", "fn", "expr", "impl", "trait", "method",
        "findings", "error", "warn", "note", "notes",
    ];
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut quiet = Vec::new();
    for (i, r) in reports.iter().enumerate() {
        let u = &r.unsafe_counts;
        if u.total() == 0 && r.shown().is_empty() && u.errors == 0 {
            quiet.push(format!(
                "{} {}{}",
                r.package.name,
                r.package.version,
                if u.forbids_unsafe {
                    " (forbids unsafe)"
                } else {
                    ""
                }
            ));
            continue;
        }
        let mut notes = Vec::new();
        if r.package.proc_macro {
            notes.push("proc-macro".to_string());
        }
        if u.forbids_unsafe {
            notes.push("forbids unsafe".to_string());
        }
        if u.errors > 0 {
            notes.push(format!("geiger could not parse {} file(s)", u.errors));
        }
        rows.push(vec![
            (i + 1).to_string(),
            r.package.name.clone(),
            r.package.version.clone(),
            r.kind.as_str().to_string(),
            u.total().to_string(),
            u.functions.to_string(),
            u.exprs.to_string(),
            u.impls.to_string(),
            u.traits.to_string(),
            u.methods.to_string(),
            r.shown().len().to_string(),
            r.count(Level::Error).to_string(),
            r.count(Level::Warning).to_string(),
            r.count(Level::Note).to_string(),
            notes.join(", "),
        ]);
    }
    let mut out = String::new();
    if rows.is_empty() {
        out.push_str("No unsafe code or san findings in the analyzed dependencies.\n");
    } else {
        let mut widths: Vec<usize> = header.iter().map(|h| h.len()).collect();
        for row in &rows {
            for (w, cell) in widths.iter_mut().zip(row) {
                *w = (*w).max(cell.chars().count());
            }
        }
        // Text columns left-aligned, numbers right-aligned.
        let left = |col: usize| matches!(col, 1 | 2 | 3 | 14);
        let mut line = |cells: &[String]| {
            let mut s = String::new();
            for (col, (cell, w)) in cells.iter().zip(&widths).enumerate() {
                if col > 0 {
                    s.push_str("  ");
                }
                if left(col) {
                    s.push_str(&format!("{cell:<w$}"));
                } else {
                    s.push_str(&format!("{cell:>w$}"));
                }
            }
            out.push_str(s.trim_end());
            out.push('\n');
        };
        line(&header.map(str::to_string));
        for row in &rows {
            line(row);
        }
    }
    if !quiet.is_empty() {
        out.push_str(&format!(
            "{} more with no unsafe code and no findings: {}\n",
            quiet.len(),
            quiet.join(", ")
        ));
    }
    out
}

/// Every finding, grouped by dependency in rank order.
pub fn render_findings(reports: &[DepReport]) -> String {
    let mut out = String::new();
    for r in reports.iter().filter(|r| !r.shown().is_empty()) {
        out.push_str(&format!(
            "\n{} {} ({}):\n",
            r.package.name,
            r.package.version,
            source_description(&r.package)
        ));
        for (f, ids) in r.shown_with_ids() {
            let path = r.relative(f).unwrap_or_else(|| outside_package(&f.path));
            out.push_str(&format!(
                "  {:<7}  {}:{}:{}  [san::{}] {}\n",
                f.level.as_sarif(),
                path,
                f.start_line,
                f.start_column,
                f.rule_id,
                f.message
            ));
            for id in ids {
                out.push_str(&format!("           id {id}\n"));
            }
        }
    }
    out
}

/// How a finding outside its package (e.g. in code a build script generated
/// into `OUT_DIR`) is shown: its file name only, not the local path.
fn outside_package(path: &Path) -> String {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    format!("<outside the package>/{name}")
}

const CRATES_IO: &[&str] = &[
    "registry+https://github.com/rust-lang/crates.io-index",
    "sparse+https://index.crates.io/",
];

/// Where a package comes from, without local paths or URL credentials.
fn source_description(p: &Package) -> String {
    match p.source.as_deref() {
        None => "path dependency".to_string(),
        Some(s) if CRATES_IO.contains(&s) => "crates.io".to_string(),
        Some(s) => {
            let (kind, rest) = s.split_once('+').unwrap_or(("", s));
            let (url, fragment) = rest.split_once('#').unwrap_or((rest, ""));
            let url = public_url(url);
            let local = || "(local)".to_string();
            match kind {
                // Registry index paths can carry tokens
                // (`https://host/t/<token>/index/`): host only.
                "registry" | "sparse" => {
                    let host = url.map_or_else(local, |u| u.origin());
                    format!("registry {host}")
                }
                // A git URL's path names the repository; credentials live in
                // the userinfo, which is dropped. The fragment is the locked
                // commit.
                "git" => {
                    let repo = url.map_or_else(local, |u| u.to_string());
                    format!("git {repo} {fragment}").trim_end().to_string()
                }
                _ => "other source".to_string(),
            }
        }
    }
}

/// `url` without credentials, query string or fragment, or `None` for a
/// local (`file:`) or unparseable URL, so no local path or secret ends up in
/// the report.
fn public_url(url: &str) -> Option<PublicUrl<'_>> {
    let url = url.split(['?', '#']).next().unwrap_or(url);
    let (scheme, rest) = url.split_once("://")?;
    if scheme.eq_ignore_ascii_case("file") || rest.is_empty() {
        return None;
    }
    let (authority, path) = rest
        .split_once('/')
        .map_or((rest, None), |(a, p)| (a, Some(p)));
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    if host.is_empty() {
        return None;
    }
    Some(PublicUrl { scheme, host, path })
}

/// A URL split by [`public_url`]: no credentials, query or fragment.
#[derive(Debug, PartialEq, Eq)]
struct PublicUrl<'a> {
    scheme: &'a str,
    host: &'a str,
    path: Option<&'a str>,
}

impl PublicUrl<'_> {
    /// `scheme://host`, without the path.
    fn origin(&self) -> String {
        format!("{}://{}", self.scheme, self.host)
    }
}

impl std::fmt::Display for PublicUrl<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.path {
            Some(path) => write!(f, "{}/{path}", self.origin()),
            None => f.write_str(&self.origin()),
        }
    }
}

/// Render the dependency SARIF log (see the README for its layout).
///
/// Locations are relative to each dependency's package root through a
/// per-package `uriBaseId`. For crates.io packages that base id resolves to
/// the package's source on docs.rs; for other sources it only carries a
/// description, so the log never contains local paths. A finding outside its
/// package (e.g. in build-script output) is reported without a location.
pub fn render_sarif(reports: &[DepReport], ok: bool, notes: &[(Level, String)]) -> String {
    let mut base_ids = serde_json::Map::new();
    let mut used_rules: Vec<&str> = Vec::new();
    let mut results = Vec::new();
    let mut deps = Vec::new();
    let mut taken = HashSet::new();
    for (i, r) in reports.iter().enumerate() {
        let p = &r.package;
        let mut base = format!("{}-{}", p.name, p.version);
        let mut n = 1;
        while !taken.insert(base.clone()) {
            n += 1;
            base = format!("{}-{}~{n}", p.name, p.version);
        }
        let mut loc = serde_json::Map::new();
        if p.source.as_deref().is_some_and(|s| CRATES_IO.contains(&s)) {
            loc.insert(
                "uri".into(),
                json!(format!(
                    "https://docs.rs/crate/{}/{}/source/",
                    p.name, p.version
                )),
            );
        }
        loc.insert(
            "description".into(),
            json!({ "text": format!("{} {} ({})", p.name, p.version, source_description(p)) }),
        );
        base_ids.insert(base.clone(), Value::Object(loc));
        let u = &r.unsafe_counts;
        deps.push(json!({
            "rank": i + 1,
            "name": p.name,
            "version": p.version,
            "source": source_description(p),
            "kind": r.kind.as_str(),
            "procMacro": p.proc_macro,
            "uriBaseId": base,
            "unsafe": {
                "functions": u.functions,
                "expressions": u.exprs,
                "impls": u.impls,
                "traits": u.traits,
                "methods": u.methods,
                "total": u.total(),
                "forbidsUnsafe": u.forbids_unsafe,
                "filesScanned": u.files,
                "filesNotParsed": u.errors,
            },
            "findings": {
                "error": r.count(Level::Error),
                "warning": r.count(Level::Warning),
                "note": r.count(Level::Note),
                "total": r.shown().len(),
            },
        }));
        for san_sarif::Entry { record: f, occurrences, grouped } in
            san_sarif::entries(&r.findings)
        {
            let rule_index = match used_rules.iter().position(|id| *id == f.rule_id) {
                Some(i) => i,
                None => {
                    used_rules.push(&f.rule_id);
                    used_rules.len() - 1
                }
            };
            let mut result = json!({
                "ruleId": f.rule_id,
                "ruleIndex": rule_index,
                "level": f.level.as_sarif(),
                "message": { "text": f.message },
                "properties": { "dependency": p.label(), "dependencyKind": r.kind.as_str() },
            });
            if occurrences > 1 {
                result["occurrenceCount"] = json!(occurrences);
            }
            if !grouped.is_empty() {
                let grouped: Vec<Value> = grouped
                    .iter()
                    .map(|(id, n)| json!({ "id": id, "count": n }))
                    .collect();
                result["properties"]["sanGrouped"] = json!(grouped);
            }
            if !f.id.is_empty() {
                result["partialFingerprints"] = json!({ san_sarif::FINGERPRINT_KEY: f.id });
            }
            if let Some(rel) = r.relative(f) {
                let start_line = f.start_line.max(1);
                let start_column = f.start_column.max(1);
                let end_line = f.end_line.max(start_line);
                let end_column = if end_line == start_line {
                    f.end_column.max(start_column)
                } else {
                    f.end_column.max(1)
                };
                result["locations"] = json!([{
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": san_sarif::encode_uri_path(&rel),
                            "uriBaseId": base,
                        },
                        "region": {
                            "startLine": start_line,
                            "startColumn": start_column,
                            "endLine": end_line,
                            "endColumn": end_column,
                        },
                    },
                }]);
            }
            results.push(result);
        }
    }
    let rules: Vec<Value> = used_rules
        .iter()
        .map(|id| match san_sarif::rules::find(id) {
            Some(rule) => json!({
                "id": rule.id,
                "shortDescription": { "text": rule.short },
                "fullDescription": { "text": rule.full },
                "helpUri": san_sarif::rule_help_uri(rule),
                "defaultConfiguration": { "level": rule.default_level.as_sarif() },
                "properties": { "tags": ["unsafe", "soundness", "dependency"] },
            }),
            None => {
                json!({ "id": id, "shortDescription": { "text": format!("san rule `{id}`.") } })
            }
        })
        .collect();
    let notifications: Vec<Value> = notes
        .iter()
        .map(|(level, text)| json!({ "level": level.as_sarif(), "message": { "text": text } }))
        .collect();
    let log = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": "san",
                "version": env!("CARGO_PKG_VERSION"),
                "semanticVersion": env!("CARGO_PKG_VERSION"),
                "informationUri": "https://github.com/ericsssan/san",
                "rules": rules,
            }},
            "automationDetails": { "id": "san-deps/" },
            "columnKind": "unicodeCodePoints",
            "originalUriBaseIds": base_ids,
            "invocations": [{
                "executionSuccessful": ok,
                "toolExecutionNotifications": notifications,
            }],
            "results": results,
            "properties": { "dependencies": deps },
        }],
    });
    let mut s = serde_json::to_string_pretty(&log).expect("serializable");
    s.push('\n');
    s
}

// ---------------------------------------------------------------------------
// Driver
// ---------------------------------------------------------------------------

/// Printed with every audit (and recorded in the SARIF log): the checks
/// above are not tamper detection.
const TAMPER_WARNING: &str = "dependency build scripts and proc macros ran during this audit \
    and can forge or hide its results; treat it as a guide, not proof (see the README)";

/// "1 dependency", "2 dependencies".
fn dependencies(n: usize) -> String {
    format!("{n} {}", if n == 1 { "dependency" } else { "dependencies" })
}

/// Run dependency mode. Returns the process exit code.
pub fn run(cargo_args: &[String], sarif: Option<&Path>, args: &DepsArgs, driver: &Path) -> i32 {
    let before_dashes = || cargo_args.iter().take_while(|a| *a != "--");
    if before_dashes().any(|a| a.starts_with("--message-format")) {
        eprintln!("error: `cargo san --deps` does not accept --message-format");
        return 2;
    }

    // 1. Graph and downloads, with the caller's environment (no build).
    let mut metadata = Command::new("cargo");
    metadata
        .args(["metadata", "--format-version", "1"])
        .args(metadata_args(cargo_args))
        .stderr(Stdio::inherit());
    let graph = match metadata.output() {
        Ok(out) if out.status.success() => parse_graph(&String::from_utf8_lossy(&out.stdout)),
        Ok(out) => Err(format!("`cargo metadata` failed ({})", out.status)),
        Err(e) => Err(format!("failed to run cargo: {e}")),
    };
    let graph = match graph {
        Ok(g) => g,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    let kinds = classify(&graph);
    let selected = match select(&graph, &kinds, args) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return 2;
        }
    };
    if selected.is_empty() {
        eprintln!("san: no dependencies to analyze");
        return 0;
    }

    // 2. Selection file and findings directory (private, fresh per run).
    let dir = match create_findings_dir() {
        Ok(dir) => FindingsDir(dir),
        Err(e) => {
            eprintln!("error: failed to create a temporary findings directory: {e}");
            return 1;
        }
    };
    let stems: Vec<String> = selected
        .iter()
        .enumerate()
        .map(|(i, p)| san_sarif::record_stem(&format!("d{i}_{}", p.name)))
        .collect();
    let selection: Vec<san_sarif::deps::Selected> = selected
        .iter()
        .zip(&stems)
        .map(|(p, stem)| san_sarif::deps::Selected {
            stem: stem.clone(),
            manifest_dir: p.manifest_dir.clone(),
        })
        .collect();
    let select_file = dir.0.join("selection");
    let written_selection = san_sarif::deps::write_selection(&select_file, &selection)
        .and_then(|()| fs::read(&select_file));
    let written_selection = match written_selection {
        Ok(bytes) => bytes,
        Err(e) => {
            eprintln!("error: failed to write {}: {e}", select_file.display());
            return 1;
        }
    };

    // A separate target directory: running everything through the driver
    // changes every crate's fingerprint, and the user's normal build cache
    // should not be thrown away (or polluted) by an audit.
    let user_target_dir = cargo_flag(cargo_args, "--target-dir").is_some();
    let target_dir = if user_target_dir {
        None
    } else {
        graph.target_dir.as_ref().map(|t| t.join("san-deps"))
    };
    let offline = before_dashes().any(|a| a == "--offline" || a == "--frozen");
    let env = scrubbed_env(std::env::vars_os(), &args.keep_env);
    let base = |sub: &str| {
        let mut cmd = Command::new("cargo");
        cmd.env_clear().envs(env.iter().cloned()).arg(sub);
        cmd
    };
    let with_common = |cmd: &mut Command| {
        if let Some(t) = &target_dir {
            cmd.arg("--target-dir").arg(t);
        }
        if !offline {
            cmd.arg("--offline");
        }
    };

    // 3. Make cargo re-run the selected packages' compilations: it would
    //    otherwise reuse cached artifacts and the driver would never see them.
    let clean_dir = target_dir
        .clone()
        .or_else(|| cargo_flag(cargo_args, "--target-dir").map(PathBuf::from));
    if clean_dir.as_ref().is_none_or(|d| d.exists()) {
        let mut clean = base("clean");
        with_common(&mut clean);
        clean.arg("--quiet");
        clean.args(clean_args(cargo_args));
        let names: BTreeSet<&str> = selected.iter().map(|p| p.name.as_str()).collect();
        for name in names {
            clean.arg("-p").arg(name);
        }
        match clean.status() {
            Ok(s) if s.success() => {}
            Ok(s) => {
                eprintln!("error: `cargo clean` of the selected dependencies failed ({s})");
                return 1;
            }
            Err(e) => {
                eprintln!("error: failed to run cargo: {e}");
                return 1;
            }
        }
    }

    // 4. The build.
    let mut cmd = base("check");
    let mut forwarded = cargo_args.to_vec();
    let pos = forwarded
        .iter()
        .position(|a| a == "--")
        .unwrap_or(forwarded.len());
    forwarded.insert(pos, "--message-format=json-render-diagnostics".into());
    cmd.args(&forwarded[..pos + 1]);
    with_common(&mut cmd);
    cmd.args(&forwarded[pos + 1..])
        .env("RUSTC_WRAPPER", driver)
        .env(san_sarif::FINDINGS_DIR_ENV, &dir.0)
        .env(san_sarif::deps::SELECT_ENV, &select_file)
        .stdout(Stdio::piped());
    let id_index: HashMap<&str, usize> = selected
        .iter()
        .enumerate()
        .map(|(i, p)| (p.id.as_str(), i))
        .collect();
    let mut compiled: Vec<Compiled> = selected.iter().map(|_| Compiled::default()).collect();
    let mut roots: Vec<Vec<PathBuf>> = selected.iter().map(|_| Vec::new()).collect();
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: failed to run cargo: {e}");
            return 1;
        }
    };
    {
        let stdout = child.stdout.take().expect("piped stdout");
        let mut out = std::io::stdout().lock();
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            let Ok(msg) = serde_json::from_str::<Value>(&line) else {
                let _ = writeln!(out, "{line}");
                continue;
            };
            if msg["reason"] != "compiler-artifact" {
                continue;
            }
            let Some(&i) = msg["package_id"].as_str().and_then(|id| id_index.get(id)) else {
                continue;
            };
            let kinds = msg["target"]["kind"].as_array();
            if kinds.is_some_and(|k| k.iter().any(|k| k == "custom-build")) {
                continue;
            }
            let c = &mut compiled[i];
            c.units += 1;
            if msg["fresh"] == true {
                c.fresh += 1;
            }
            if let Some(src) = msg["target"]["src_path"].as_str() {
                roots[i].push(PathBuf::from(src));
            }
            for f in msg["filenames"].as_array().into_iter().flatten() {
                let Some(d) = f.as_str().and_then(|f| dep_info_path(Path::new(f))) else {
                    continue;
                };
                if let Ok(text) = fs::read_to_string(&d) {
                    // Relative paths are relative to rustc's working
                    // directory: the package or the workspace root.
                    let bases = [
                        Some(&selected[i].manifest_dir),
                        graph.workspace_root.as_ref(),
                    ];
                    c.sources.extend(parse_dep_info(&text).into_iter().map(|p| {
                        if p.is_absolute() {
                            return p;
                        }
                        bases
                            .iter()
                            .flatten()
                            .map(|b| b.join(&p))
                            .find(|p| p.is_file())
                            .unwrap_or(p)
                    }));
                }
            }
        }
    }
    let status = match child.wait() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: failed to run cargo: {e}");
            return 1;
        }
    };
    let mut code = status.code().unwrap_or(1);

    // 5. Completeness: every compiled unit of a selected package must have
    //    left a record file, written under the settings cargo san passed,
    //    and the selection file must be unchanged. This catches lost records
    //    and configuration overrides (e.g. a `.cargo/config.toml` `[env]`
    //    entry), not deliberate tampering: build scripts and proc macros run
    //    as the same user, see the same environment variables (cargo passes
    //    them on; they cannot be hidden from build scripts), and can forge
    //    records or edit the selection and restore it before the build ends.
    let mut notes: Vec<(Level, String)> = vec![(Level::Warning, TAMPER_WARNING.to_string())];
    let mut ok = status.success();
    if !ok {
        notes.push((
            Level::Error,
            "the build failed; results cover only the dependencies compiled before it stopped"
                .into(),
        ));
    }
    if fs::read(&select_file).ok().as_ref() != Some(&written_selection) {
        notes.push((
            Level::Error,
            "the dependency selection file changed during the build; something in the \
             build modified it, so these results are incomplete or altered"
                .into(),
        ));
        ok = false;
    }
    let expected_env = san_sarif::EnvStamp::new(Some(dir.0.as_os_str()), None, None);
    match san_sarif::list_record_files(&dir.0) {
        Ok(files) => {
            let tampered: BTreeSet<&str> = files
                .iter()
                .filter(|f| f.env.as_ref() != Some(&expected_env))
                .map(|f| f.stem.as_str())
                .collect();
            let mut missing = Vec::new();
            for (i, c) in compiled.iter().enumerate() {
                let got = files.iter().filter(|f| f.stem == stems[i]).count();
                if got < c.units {
                    missing.push(format!(
                        "{} ({got} of {} unit(s){})",
                        selected[i].label(),
                        c.units,
                        if c.fresh > 0 {
                            ", reused from cache"
                        } else {
                            ""
                        }
                    ));
                }
            }
            if !tampered.is_empty() {
                notes.push((
                    Level::Error,
                    format!(
                        "san-driver saw different SAN_SARIF_* settings than cargo san set for \
                         {} record file(s); the build environment overrides them, so these \
                         results are incomplete or altered",
                        tampered.len()
                    ),
                ));
                ok = false;
            }
            if !missing.is_empty() {
                notes.push((
                    Level::Error,
                    format!(
                        "{} compiled but not analyzed: {}",
                        dependencies(missing.len()),
                        missing.join(", ")
                    ),
                ));
                ok = false;
            }
        }
        Err(e) => {
            notes.push((
                Level::Error,
                format!("could not read the findings directory: {e}"),
            ));
            ok = false;
        }
    }
    let mut records = match san_sarif::collect_records_by_stem(&dir.0) {
        Ok(r) => r,
        Err(e) => {
            notes.push((Level::Error, format!("could not read the findings: {e}")));
            ok = false;
            BTreeMap::new()
        }
    };

    // 6. Report the packages that were actually compiled.
    let mut reports: Vec<DepReport> = Vec::new();
    let mut not_compiled = 0;
    for (i, p) in selected.iter().enumerate() {
        if compiled[i].units == 0 {
            not_compiled += 1;
            continue;
        }
        reports.push(DepReport {
            package: (*p).clone(),
            kind: kinds.get(&p.id).copied().unwrap_or(Kind::Normal),
            unsafe_counts: count_unsafe(&compiled[i].sources, &p.manifest_dir, &roots[i]),
            findings: san_sarif::group(&records.remove(&stems[i]).unwrap_or_default()),
        });
    }
    // After a failed build, "not compiled" says nothing about the graph.
    if not_compiled > 0 && status.success() {
        notes.push((
            Level::Note,
            format!(
                "{} selected but not compiled by this build (other platforms, disabled \
                 features, or dev-dependencies without --all-targets) and not reported",
                dependencies(not_compiled)
            ),
        ));
    }
    rank(&mut reports);

    let mut out = std::io::stdout().lock();
    let _ = writeln!(
        out,
        "\nsan: analyzed {}; unsafe counts by cargo-geiger's scanner (used code, tests \
         excluded); build scripts are not analyzed\n",
        dependencies(reports.len())
    );
    let _ = write!(out, "{}", render_table(&reports));
    let _ = write!(out, "{}", render_findings(&reports));
    drop(out);
    for (level, text) in &notes {
        let label = match level {
            Level::Error => "error",
            Level::Warning => "warning",
            Level::Note => "note",
        };
        eprintln!("{label}: {text}");
    }
    if !ok && code == 0 {
        code = 1;
    }

    if let Some(path) = sarif {
        let log = render_sarif(&reports, ok, &notes);
        let written = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map_or(Ok(()), fs::create_dir_all)
            .and_then(|()| fs::write(path, log));
        match written {
            Ok(()) => {
                let n: usize = reports.iter().map(|r| r.shown().len()).sum();
                eprintln!("san: wrote {n} dependency finding(s) to {}", path.display());
            }
            Err(e) => {
                eprintln!("error: failed to write {}: {e}", path.display());
                if code == 0 {
                    code = 1;
                }
            }
        }
    }
    code
}

#[cfg(test)]
mod tests;
