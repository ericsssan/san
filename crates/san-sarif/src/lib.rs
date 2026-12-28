//! SARIF 2.1.0 output for `san`.
//!
//! This crate has no `rustc_private` dependencies so both halves of the
//! pipeline can use it:
//!
//! * `san-driver` runs once per crate (possibly in parallel). When
//!   [`FINDINGS_DIR_ENV`] is set it appends one [`Record`] per finding to a
//!   per-invocation file in that directory ([`write_records`]).
//! * `cargo san --sarif <path>` creates that directory, runs `cargo check`,
//!   then merges every record into a single SARIF log with one run
//!   ([`collect_records`] + [`write_sarif`]).
//!
//! The log follows the subset of SARIF that GitHub code scanning ingests:
//! one run per tool, `tool.driver.rules` with descriptions, results with a
//! `ruleId`/`ruleIndex`, `level`, `message.text`, and a physical location
//! whose `artifactLocation.uri` is relative to the repository root
//! (`uriBaseId: "%SRCROOT%"`) with a 1-based line/column `region`. The log
//! never contains absolute local paths.

pub mod deps;
pub mod rules;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// Directory `san-driver` writes per-crate finding records into.
/// Set by `cargo san --sarif`; not intended to be set by hand.
pub const FINDINGS_DIR_ENV: &str = "SAN_SARIF_DIR";

/// Set (by `cargo san --unresolved`) to have the driver also list the contract
/// preconditions it neither checked nor reported.
pub const UNRESOLVED_ENV: &str = "SAN_UNRESOLVED";

/// Set (by `cargo san --baseline`) to have the driver record its findings
/// without printing them: cargo san prints the new ones itself.
pub const QUIET_ENV: &str = "SAN_QUIET";

/// Set by every `cargo san` run whose output the driver prints. The analyzed
/// repository can add variables to the compiler's environment, or change them,
/// but not remove one: while this exists, nothing makes the driver quiet.
pub const PRINT_ENV: &str = "SAN_PRINT";

/// Set by every run over the workspace. While it exists, the driver does not
/// switch to dependency mode.
pub const WORKSPACE_ENV: &str = "SAN_WORKSPACE_RUN";

/// The name of a compiled unit, as in its `lib<name>.rmeta` artifact.
pub fn unit_name(crate_name: &str, extra_filename: &str) -> String {
    format!("{crate_name}{extra_filename}")
}

/// The value of the variable `name`, if it has one. `cargo san` passes the
/// variables it does not use as empty, so that the analyzed repository's
/// `[env]` table cannot set them.
pub fn env_set(name: &str) -> Option<std::ffi::OsString> {
    std::env::var_os(name).filter(|v| !v.is_empty())
}

/// `text` with control and text-direction characters escaped. Messages quote
/// the analyzed source, which must not be able to drive a terminal or a log.
pub fn printable(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        let direction = matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}')
            || matches!(c, '\u{2066}'..='\u{2069}');
        if c.is_control() || direction {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    // GitHub Actions reads `##[command]` anywhere in a line.
    out.replace("##[", "#\\u{23}[")
}

/// Key of a finding's identifier in a SARIF result's `partialFingerprints`.
pub const FINGERPRINT_KEY: &str = "sanFindingId/v1";

/// Repository root, passed to `san-driver` so it can prefer macro call sites
/// inside the repository. Set by `cargo san --sarif`.
pub const ROOT_ENV: &str = "SAN_SARIF_ROOT";

/// Directories under the root that do not count as repository sources
/// (cargo's target directory), as a `PATH`-style list. Set by
/// `cargo san --sarif`.
pub const EXCLUDE_ENV: &str = "SAN_SARIF_EXCLUDE";

/// Extension of the per-invocation record files inside [`FINDINGS_DIR_ENV`].
pub const RECORD_FILE_EXT: &str = "san-findings";

/// `uriBaseId` used for paths relative to the repository root.
pub const SRCROOT: &str = "%SRCROOT%";

const SCHEMA_URI: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const INFORMATION_URI: &str = "https://github.com/ericsssan/san";
const RULE_HELP_BASE: &str = "https://github.com/ericsssan/san/blob/main/crates/san/src/";

/// SARIF result level. Mirrors `san::Severity` (Error / Warning / Info).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    Error,
    Warning,
    Note,
}

impl Level {
    /// The SARIF `level` string.
    pub fn as_sarif(self) -> &'static str {
        match self {
            Level::Error => "error",
            Level::Warning => "warning",
            Level::Note => "note",
        }
    }

    fn parse(s: &str) -> Option<Level> {
        match s {
            "error" => Some(Level::Error),
            "warning" => Some(Level::Warning),
            "note" => Some(Level::Note),
            _ => None,
        }
    }
}

/// One finding with a resolved source location.
///
/// Lines and columns are 1-based. Columns count Unicode scalar values
/// (SARIF `columnKind: "unicodeCodePoints"`), and `end_column` is exclusive,
/// i.e. it points at the character just after the flagged span.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Record {
    /// Absolute path of the source file (as the compiler saw it).
    pub path: PathBuf,
    pub start_line: u32,
    pub start_column: u32,
    pub end_line: u32,
    pub end_column: u32,
    pub rule_id: String,
    pub level: Level,
    pub message: String,
    /// Identifier that survives unrelated edits (empty if not known).
    pub id: String,
    /// Explanation for a maintainer, one item per line (may be empty).
    pub detail: String,
    /// Another rule reports the same code: logged and compared, not printed.
    pub hidden: bool,
    /// Nothing a plain run or its log reports: kept so that a comparison with a
    /// baseline sees it.
    pub silent: bool,
}

// ---------------------------------------------------------------------------
// Record files (driver → cargo-san)
// ---------------------------------------------------------------------------

/// Escape a field for the tab-separated record format.
fn escape_field(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c => out.push(c),
        }
    }
    out
}

fn unescape_field(s: &str) -> Option<String> {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next()? {
            '\\' => out.push('\\'),
            't' => out.push('\t'),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            _ => return None,
        }
    }
    Some(out)
}

impl Record {
    /// Serialize as one line (without the trailing newline).
    pub fn to_line(&self) -> String {
        format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            escape_field(&self.rule_id),
            self.level.as_sarif(),
            escape_field(&self.path.to_string_lossy()),
            self.start_line,
            self.start_column,
            self.end_line,
            self.end_column,
            escape_field(&self.message),
            escape_field(&self.id),
            escape_field(&self.detail),
            if self.silent {
                "silent"
            } else if self.hidden {
                "hidden"
            } else {
                ""
            },
        )
    }

    /// Parse a line produced by [`Record::to_line`].
    pub fn from_line(line: &str) -> Option<Record> {
        let mut it = line.split('\t');
        let rule_id = unescape_field(it.next()?)?;
        let level = Level::parse(it.next()?)?;
        let path = PathBuf::from(unescape_field(it.next()?)?);
        let start_line = it.next()?.parse().ok()?;
        let start_column = it.next()?.parse().ok()?;
        let end_line = it.next()?.parse().ok()?;
        let end_column = it.next()?.parse().ok()?;
        let message = unescape_field(it.next()?)?;
        let id = unescape_field(it.next()?)?;
        let detail = unescape_field(it.next()?)?;
        let (hidden, silent) = match it.next()? {
            "" => (false, false),
            "hidden" => (true, false),
            "silent" => (false, true),
            _ => return None,
        };
        if it.next().is_some() || rule_id.is_empty() {
            return None;
        }
        Some(Record {
            path,
            start_line,
            start_column,
            end_line,
            end_column,
            rule_id,
            level,
            message,
            id,
            detail,
            hidden,
            silent,
        })
    }
}

/// The `SAN_SARIF_*` values a process saw. The driver stamps them into each
/// record file so `cargo san` can tell when the analyzed repository forced
/// different values on rustc (cargo's `.cargo/config.toml` `[env]` table
/// with `force = true`), e.g. to exclude its own sources.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvStamp {
    pub findings_dir: String,
    pub root: String,
    pub exclude: String,
}

impl EnvStamp {
    /// Values as passed (missing variables are empty).
    pub fn new(
        findings_dir: Option<&std::ffi::OsStr>,
        root: Option<&std::ffi::OsStr>,
        exclude: Option<&std::ffi::OsStr>,
    ) -> EnvStamp {
        let s = |v: Option<&std::ffi::OsStr>| {
            v.map(|v| v.to_string_lossy().into_owned())
                .unwrap_or_default()
        };
        EnvStamp {
            findings_dir: s(findings_dir),
            root: s(root),
            exclude: s(exclude),
        }
    }

    /// Values in this process's environment.
    pub fn current() -> EnvStamp {
        let v = |k| std::env::var_os(k);
        EnvStamp::new(
            v(FINDINGS_DIR_ENV).as_deref(),
            v(ROOT_ENV).as_deref(),
            v(EXCLUDE_ENV).as_deref(),
        )
    }

    fn to_line(&self) -> String {
        format!(
            "{ENV_HEADER}\t{}\t{}\t{}",
            escape_field(&self.findings_dir),
            escape_field(&self.root),
            escape_field(&self.exclude)
        )
    }

    fn from_line(line: &str) -> Option<EnvStamp> {
        let mut it = line
            .strip_prefix(ENV_HEADER)?
            .strip_prefix('\t')?
            .split('\t');
        let stamp = EnvStamp {
            findings_dir: unescape_field(it.next()?)?,
            root: unescape_field(it.next()?)?,
            exclude: unescape_field(it.next()?)?,
        };
        it.next().is_none().then_some(stamp)
    }
}

/// First line of every record file: the [`EnvStamp`] the driver saw.
const ENV_HEADER: &str = "#san-env";

/// Second line: the kind of target ([`Target::kind`]).
const TARGET_HEADER: &str = "#san-target\t";

/// Third line: the [`unit_name`] of the compiled unit.
const UNIT_HEADER: &str = "#san-unit\t";

/// One record file found in the findings directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordFile {
    /// Crate stem (see [`record_stem`]).
    pub stem: String,
    /// The environment the writing driver saw; `None` if the header is
    /// missing or malformed.
    pub env: Option<EnvStamp>,
}

/// Write `records` to a fresh file in `dir`, preceded by the current
/// [`EnvStamp`]. `stem` should identify the invocation (e.g. crate name); the
/// process id is appended so parallel compilations never collide. `kind` is
/// the [`Target::kind`] and `unit` the [`Target::unit`].
///
/// `dir` must already exist: it is created (privately) by `cargo san`, and
/// the driver deliberately never creates it itself.
pub fn write_records(
    dir: &Path,
    stem: &str,
    kind: &str,
    unit: &str,
    records: &[Record],
) -> io::Result<PathBuf> {
    let stem = record_stem(stem);
    let mut n = 0u32;
    loop {
        let path = dir.join(format!(
            "{stem}-{}-{n}.{RECORD_FILE_EXT}",
            std::process::id()
        ));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(mut f) => {
                let mut buf = EnvStamp::current().to_line();
                buf.push('\n');
                buf.push_str(TARGET_HEADER);
                buf.push_str(&escape_field(kind));
                buf.push('\n');
                buf.push_str(UNIT_HEADER);
                buf.push_str(&escape_field(unit));
                buf.push('\n');
                for r in records {
                    buf.push_str(&r.to_line());
                    buf.push('\n');
                }
                if let Err(e) = f.write_all(buf.as_bytes()) {
                    // A partial file would pass for a crate with fewer findings.
                    let _ = fs::remove_file(&path);
                    return Err(e);
                }
                return Ok(path);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => n += 1,
            Err(e) => return Err(e),
        }
    }
}

/// File-name stem used for a crate's record files: the crate name with
/// anything but ASCII alphanumerics, `-` and `_` replaced by `_`.
pub fn record_stem(crate_name: &str) -> String {
    crate_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Every record file in `dir` (one per compiler invocation that ran the
/// analysis, even with zero findings), with the environment it was written
/// under.
pub fn list_record_files(dir: &Path) -> io::Result<Vec<RecordFile>> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let Some(stem) = record_file_stem(name) else {
            continue;
        };
        let text = fs::read_to_string(entry.path())?;
        files.push(RecordFile {
            stem: stem.to_string(),
            env: text.lines().next().and_then(EnvStamp::from_line),
        });
    }
    files.sort_by(|a, b| a.stem.cmp(&b.stem));
    Ok(files)
}

/// The stem of a record file name `<stem>-<pid>-<n>.san-findings`.
fn record_file_stem(name: &str) -> Option<&str> {
    let base = name.strip_suffix(RECORD_FILE_EXT)?.strip_suffix('.')?;
    let mut parts = base.rsplitn(3, '-');
    let (Some(_n), Some(_pid), Some(stem)) = (parts.next(), parts.next(), parts.next()) else {
        return None;
    };
    Some(stem)
}

/// The findings of one compiler invocation, that is of one target. A finding
/// appears as often as it was made.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Target {
    /// What was built: `lib`, `bin` or `proc-macro`, with ` test` for a test
    /// build.
    pub kind: String,
    /// The [`unit_name`] of the compiled unit.
    pub unit: String,
    pub records: Vec<Record>,
}

fn read_target(path: &Path) -> io::Result<Target> {
    let text = fs::read_to_string(path)?;
    let header = |name| {
        let line = text.lines().find_map(|l| l.strip_prefix(name));
        line.and_then(unescape_field).unwrap_or_default()
    };
    Ok(Target {
        kind: header(TARGET_HEADER),
        unit: header(UNIT_HEADER),
        records: text.lines().filter_map(Record::from_line).collect(),
    })
}

/// Read every record file in `dir`, grouped by stem. Malformed lines are
/// skipped. Used by dependency mode, where the stem identifies the package.
pub fn collect_records_by_stem(dir: &Path) -> io::Result<BTreeMap<String, Vec<Target>>> {
    let mut groups: BTreeMap<String, Vec<Target>> = Default::default();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(stem) = name.to_str().and_then(record_file_stem) else {
            continue;
        };
        groups.entry(stem.to_string()).or_default().push(read_target(&entry.path())?);
    }
    Ok(groups)
}

/// Read every record file in `dir`. Malformed lines are skipped.
pub fn collect_records(dir: &Path) -> io::Result<Vec<Target>> {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut targets = Vec::new();
    for entry in entries {
        let path = entry?.path();
        if path.extension().is_some_and(|e| e == RECORD_FILE_EXT) {
            targets.push(read_target(&path)?);
        }
    }
    Ok(targets)
}

/// The distinct records of `targets`, sorted, each with the number of times
/// the target that has the most of it has it. The same source is often
/// analyzed more than once, e.g. as part of both the lib and its test target.
pub fn group(targets: &[Target]) -> Vec<(Record, usize)> {
    let mut all: BTreeMap<&Record, usize> = BTreeMap::new();
    for target in targets {
        let mut here: BTreeMap<&Record, usize> = BTreeMap::new();
        for r in &target.records {
            *here.entry(r).or_default() += 1;
        }
        for (r, n) in here {
            let most = all.entry(r).or_default();
            *most = n.max(*most);
        }
    }
    all.into_iter().map(|(r, n)| (r.clone(), n)).collect()
}

/// One SARIF result: a record, how often it was made, and the hidden findings
/// about the same code, by identifier and count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry<'a> {
    pub record: &'a Record,
    pub occurrences: usize,
    pub grouped: Vec<(&'a str, usize)>,
}

/// Whether two records are about exactly the same source.
pub fn same_code(a: &Record, b: &Record) -> bool {
    (&a.path, a.start_line, a.start_column, a.end_line, a.end_column)
        == (&b.path, b.start_line, b.start_column, b.end_line, b.end_column)
}

/// `records` (as [`group`] returns them) as results: a hidden finding goes
/// with a printed one about exactly the same code, and is a result of its own
/// otherwise. Silent findings are no results.
pub fn entries(records: &[(Record, usize)]) -> Vec<Entry<'_>> {
    let at = |r: &Record| (r.path.clone(), r.start_line, r.start_column, r.end_line, r.end_column);
    let mut entries: Vec<Entry<'_>> = Vec::new();
    let mut printed = std::collections::HashMap::new();
    for (record, occurrences) in records.iter().filter(|(r, _)| !r.hidden && !r.silent) {
        printed.entry(at(record)).or_insert(entries.len());
        entries.push(Entry { record, occurrences: *occurrences, grouped: Vec::new() });
    }
    for (record, occurrences) in records.iter().filter(|(r, _)| r.hidden) {
        match printed.get(&at(record)) {
            Some(&i) => entries[i].grouped.push((&record.id, *occurrences)),
            None => {
                entries.push(Entry { record, occurrences: *occurrences, grouped: Vec::new() });
            }
        }
    }
    entries.sort_by_key(|e| e.record);
    entries
}

/// How many findings have one identifier in one kind of target.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Tally {
    /// Those a plain run reports or logs.
    pub count: usize,
    /// Those of them that are errors.
    pub errors: usize,
    /// Those that are [`Record::silent`], not part of `count`.
    pub silent: usize,
    /// `count` without the hidden findings that a printed one about the same
    /// code stands for.
    pub reported: usize,
}

impl Tally {
    /// The larger number of each.
    pub fn max(self, other: Tally) -> Tally {
        Tally {
            count: self.count.max(other.count),
            errors: self.errors.max(other.errors),
            silent: self.silent.max(other.silent),
            reported: self.reported.max(other.reported),
        }
    }
}

/// Identifier to kind of target to numbers.
pub type Tallies = BTreeMap<String, BTreeMap<String, Tally>>;

/// The findings of `targets` by identifier and kind of target: the largest
/// numbers any one target of the kind has, wherever in the sources they are.
pub fn tally(targets: &[Target]) -> Tallies {
    let at = |r: &Record| (r.path.clone(), r.start_line, r.start_column, r.end_line, r.end_column);
    let mut all = Tallies::new();
    for target in targets {
        let mut printed: BTreeMap<_, usize> = BTreeMap::new();
        for r in target.records.iter().filter(|r| !r.hidden && !r.silent) {
            *printed.entry(at(r)).or_default() += 1;
        }
        let mut here: BTreeMap<&str, Tally> = BTreeMap::new();
        let mut hidden: BTreeMap<_, usize> = BTreeMap::new();
        for r in &target.records {
            let tally = here.entry(&r.id).or_default();
            if r.silent {
                tally.silent += 1;
                continue;
            }
            tally.count += 1;
            tally.reported += 1;
            tally.errors += usize::from(r.level == Level::Error);
            if r.hidden {
                *hidden.entry((r.id.as_str(), at(r))).or_default() += 1;
            }
        }
        for ((id, place), n) in hidden {
            // Each printed finding stands for one, whatever its identifier.
            let free = printed.get_mut(&place);
            let stood_for = free.map_or(0, |free| {
                let taken = n.min(*free);
                *free -= taken;
                taken
            });
            if let Some(tally) = here.get_mut(id) {
                tally.reported -= stood_for;
            }
        }
        for (id, n) in here {
            let kinds = all.entry(id.to_string()).or_default();
            let most = kinds.entry(target.kind.clone()).or_default();
            *most = most.max(n);
        }
    }
    all
}

// ---------------------------------------------------------------------------
// JSON / URI helpers
// ---------------------------------------------------------------------------

/// Quote `s` as a JSON string literal.
fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Percent-encode a path for use in a URI reference, keeping `/` separators
/// and RFC 3986 unreserved characters as-is.
pub fn encode_uri_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for b in path.bytes() {
        let keep = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/');
        if keep {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// Convert a path to forward-slash form.
fn slashes(p: &Path) -> String {
    let s = p.to_string_lossy();
    if std::path::MAIN_SEPARATOR == '\\' {
        s.replace('\\', "/")
    } else {
        s.into_owned()
    }
}

fn canonical(p: &Path) -> PathBuf {
    fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
}

/// Which files count as part of the repository: everything under `root`
/// except the excluded directories (cargo's target directory, where build
/// scripts write generated code that is not in git).
#[derive(Debug, Clone)]
pub struct SourceScope {
    root: PathBuf,
    excluded: Vec<PathBuf>,
    /// Git-tracked paths (relative, forward slashes). These are always in
    /// scope, even inside an excluded directory.
    tracked: Option<std::collections::HashSet<String>>,
}

impl SourceScope {
    /// Scope covering everything under `root`.
    pub fn new(root: &Path) -> SourceScope {
        SourceScope {
            root: canonical(root),
            excluded: Vec::new(),
            tracked: None,
        }
    }

    /// Never exclude these git-tracked files (paths relative to the root).
    ///
    /// The target directory can be configured by the analyzed repository
    /// itself (`.cargo/config.toml` `build.target-dir`), so excluding it
    /// alone would let a change hide findings in real sources by pointing
    /// the target dir at them. Exclusion only ever drops untracked files.
    pub fn keep_tracked(mut self, tracked: impl IntoIterator<Item = String>) -> SourceScope {
        self.tracked = Some(tracked.into_iter().collect());
        self
    }

    /// Exclude `dir` (and everything below it). A `dir` that is the root or
    /// contains it is ignored rather than excluding everything.
    pub fn exclude(mut self, dir: &Path) -> SourceScope {
        self.excluded.push(canonical(dir));
        self
    }

    /// The scope `cargo san --sarif` passes to the driver via [`ROOT_ENV`]
    /// and [`EXCLUDE_ENV`], if set.
    pub fn from_env() -> Option<SourceScope> {
        let root = env_set(ROOT_ENV)?;
        let mut scope = SourceScope::new(Path::new(&root));
        if let Some(list) = env_set(EXCLUDE_ENV) {
            for dir in std::env::split_paths(&list) {
                scope = scope.exclude(&dir);
            }
        }
        Some(scope)
    }

    /// Value for [`EXCLUDE_ENV`].
    pub fn excluded_env_value(&self) -> Option<std::ffi::OsString> {
        std::env::join_paths(&self.excluded).ok()
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Whether `path` (symlinks resolved) is under the root, ignoring
    /// exclusions and the tracked-file list.
    pub fn under_root(&self, path: &Path) -> bool {
        canonical(path).starts_with(&self.root)
    }

    /// `path` relative to the root, in forward-slash form, or `None` if it is
    /// outside the scope. Symlinks are resolved first, so a link inside the
    /// repository that points outside it counts as outside.
    pub fn relative(&self, path: &Path) -> Option<String> {
        let path = canonical(path);
        let s = slashes(path.strip_prefix(&self.root).ok()?);
        if s.is_empty() {
            return None;
        }
        let excluded = self
            .excluded
            .iter()
            .any(|ex| !self.root.starts_with(ex) && path.starts_with(ex));
        let tracked = self.tracked.as_ref().is_some_and(|t| t.contains(&s));
        (!excluded || tracked).then_some(s)
    }
}

// ---------------------------------------------------------------------------
// SARIF writer
// ---------------------------------------------------------------------------

/// Run-level outcome recorded in the log's `invocations[0]`.
#[derive(Debug, Clone)]
pub struct RunInfo {
    /// `executionSuccessful`: false when the analysis is known to be
    /// incomplete (e.g. a crate left no findings record).
    pub execution_successful: bool,
    /// Extra `toolExecutionNotifications` (level, message).
    pub notifications: Vec<(Level, String)>,
}

impl Default for RunInfo {
    fn default() -> Self {
        RunInfo {
            execution_successful: true,
            notifications: Vec::new(),
        }
    }
}

/// How many records [`write_sarif`] wrote as results and how many it left out.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Summary {
    pub written: usize,
    /// Records whose file lies outside the scope (outside the root, or in
    /// cargo's target directory). They are left out because
    /// GitHub requires a location on every result, and an absolute path
    /// would leak the local file system layout into the log.
    pub omitted: usize,
}

/// Write a SARIF 2.1.0 log of the findings of `targets` as a single run.
/// Equal findings are one result, with an `occurrenceCount`; the run's
/// `sanCounts` property counts all of them by identifier.
///
/// Artifact URIs are relative to the scope's root (normally the repository
/// root, so GitHub can map results onto files). Records in files outside the
/// scope are left out (see [`Summary::omitted`]). The log contains no
/// absolute paths.
///
/// The run's `invocations[0]` carries `info`, plus a warning notification
/// with the number of left-out findings when there are any.
pub fn write_sarif(
    out: &mut dyn Write,
    targets: &[Target],
    scope: &SourceScope,
    info: &RunInfo,
) -> io::Result<Summary> {
    let (json, summary) = render_sarif(targets, scope, info);
    out.write_all(json.as_bytes())?;
    Ok(summary)
}

/// Render the SARIF log as a string. See [`write_sarif`].
pub fn render_sarif(targets: &[Target], scope: &SourceScope, info: &RunInfo) -> (String, Summary) {
    let records = group(targets);
    let results = entries(&records);
    let located: Vec<(&Entry<'_>, String)> = results
        .iter()
        .filter_map(|e| scope.relative(&e.record.path).map(|rel| (e, rel)))
        .collect();
    let summary = Summary {
        written: located.len(),
        omitted: results.len() - located.len(),
    };

    // Rules: the full catalog, plus any id we somehow do not know about so
    // every result's `ruleIndex` stays valid.
    let mut rule_ids: Vec<&str> = rules::RULES.iter().map(|r| r.id).collect();
    let mut extra: BTreeSet<&str> = BTreeSet::new();
    for r in located.iter().map(|(e, _)| e.record) {
        if rules::find(&r.rule_id).is_none() {
            extra.insert(&r.rule_id);
        }
    }
    rule_ids.extend(extra.iter().copied());

    let mut s = String::new();
    s.push_str("{\n");
    let _ = writeln!(s, "  \"$schema\": {},", json_str(SCHEMA_URI));
    s.push_str("  \"version\": \"2.1.0\",\n");
    s.push_str("  \"runs\": [\n    {\n");

    // tool
    s.push_str("      \"tool\": {\n        \"driver\": {\n");
    s.push_str("          \"name\": \"san\",\n");
    let _ = writeln!(
        s,
        "          \"version\": {},",
        json_str(env!("CARGO_PKG_VERSION"))
    );
    let _ = writeln!(
        s,
        "          \"semanticVersion\": {},",
        json_str(env!("CARGO_PKG_VERSION"))
    );
    let _ = writeln!(
        s,
        "          \"informationUri\": {},",
        json_str(INFORMATION_URI)
    );
    s.push_str("          \"rules\": [");
    for (i, id) in rule_ids.iter().enumerate() {
        s.push_str(if i == 0 { "\n" } else { ",\n" });
        push_rule(&mut s, id);
    }
    s.push_str(if rule_ids.is_empty() {
        "]\n"
    } else {
        "\n          ]\n"
    });
    s.push_str("        }\n      },\n");

    // `%SRCROOT%` is deliberately not defined in `originalUriBaseIds`: that
    // would put the absolute local checkout path into the log. Consumers
    // (GitHub included) resolve it to the repository root.
    s.push_str("      \"columnKind\": \"unicodeCodePoints\",\n");
    push_counts(&mut s, targets);

    // invocation: success flag and notifications (incl. left-out findings)
    let mut notes = info.notifications.clone();
    if summary.omitted > 0 {
        notes.push((
            Level::Warning,
            format!(
                "{} finding(s) were left out of this log because their files are outside \
                 the repository or in cargo's target directory (e.g. build-script output).",
                summary.omitted
            ),
        ));
    }
    s.push_str("      \"invocations\": [\n        {\n");
    let _ = write!(
        s,
        "          \"executionSuccessful\": {}",
        info.execution_successful
    );
    if !notes.is_empty() {
        s.push_str(",\n          \"toolExecutionNotifications\": [");
        for (i, (level, text)) in notes.iter().enumerate() {
            s.push_str(if i == 0 { "\n" } else { ",\n" });
            let _ = write!(
                s,
                "            {{ \"level\": {}, \"message\": {{ \"text\": {} }} }}",
                json_str(level.as_sarif()),
                json_str(text)
            );
        }
        s.push_str("\n          ]");
    }
    s.push_str("\n        }\n      ],\n");

    // results
    s.push_str("      \"results\": [");
    for (i, (entry, rel)) in located.iter().enumerate() {
        let r = entry.record;
        s.push_str(if i == 0 { "\n" } else { ",\n" });
        let rule_index = rule_ids.iter().position(|id| *id == r.rule_id).unwrap_or(0);
        push_result(&mut s, entry, rule_index, rel);
    }
    s.push_str(if located.is_empty() {
        "]\n"
    } else {
        "\n      ]\n"
    });

    s.push_str("    }\n  ]\n}\n");
    (s, summary)
}

/// Link to the checker source of `rule` (SARIF `helpUri`).
pub fn rule_help_uri(rule: &rules::Rule) -> String {
    // `../contracts/std.toml`: resolve the `..` here, since SARIF viewers
    // don't normalise the URI.
    match rule.source.strip_prefix("../") {
        Some(rest) => format!("{}{rest}", RULE_HELP_BASE.trim_end_matches("src/")),
        None => format!("{RULE_HELP_BASE}{}", rule.source),
    }
}

fn push_rule(s: &mut String, id: &str) {
    let (short, full, level, help_uri) = match rules::find(id) {
        Some(r) => (
            r.short.to_string(),
            r.full.to_string(),
            r.default_level,
            Some(rule_help_uri(r)),
        ),
        None => (
            format!("san rule `{id}`."),
            format!("san rule `{id}`."),
            Level::Warning,
            None,
        ),
    };
    let name = pascal_case(id);
    s.push_str("            {\n");
    let _ = writeln!(s, "              \"id\": {},", json_str(id));
    let _ = writeln!(s, "              \"name\": {},", json_str(&name));
    let _ = writeln!(
        s,
        "              \"shortDescription\": {{ \"text\": {} }},",
        json_str(&short)
    );
    let _ = writeln!(
        s,
        "              \"fullDescription\": {{ \"text\": {} }},",
        json_str(&full)
    );
    let help = match &help_uri {
        Some(u) => format!("{full}\n\nChecker source: {u}"),
        None => full.clone(),
    };
    let _ = writeln!(
        s,
        "              \"help\": {{ \"text\": {} }},",
        json_str(&help)
    );
    if let Some(u) = &help_uri {
        let _ = writeln!(s, "              \"helpUri\": {},", json_str(u));
    }
    let _ = writeln!(
        s,
        "              \"defaultConfiguration\": {{ \"level\": {} }},",
        json_str(level.as_sarif())
    );
    s.push_str("              \"properties\": { \"tags\": [\"unsafe\", \"soundness\"] }\n");
    s.push_str("            }");
}

fn push_result(s: &mut String, entry: &Entry<'_>, rule_index: usize, rel_path: &str) {
    let Entry { record: r, occurrences, grouped } = entry;
    let artifact = format!(
        "{{ \"uri\": {}, \"uriBaseId\": {} }}",
        json_str(&encode_uri_path(rel_path)),
        json_str(SRCROOT)
    );
    // SARIF requires positive line/column numbers; clamp defensively.
    let start_line = r.start_line.max(1);
    let start_column = r.start_column.max(1);
    let end_line = r.end_line.max(start_line);
    let end_column = if end_line == start_line {
        r.end_column.max(start_column)
    } else {
        r.end_column.max(1)
    };

    s.push_str("        {\n");
    let _ = writeln!(s, "          \"ruleId\": {},", json_str(&r.rule_id));
    let _ = writeln!(s, "          \"ruleIndex\": {rule_index},");
    let _ = writeln!(s, "          \"level\": {},", json_str(r.level.as_sarif()));
    let _ = writeln!(
        s,
        "          \"message\": {{ \"text\": {} }},",
        json_str(&if r.detail.is_empty() {
            r.message.clone()
        } else {
            format!("{}\n{}", r.message, r.detail)
        })
    );
    if *occurrences > 1 {
        let _ = writeln!(s, "          \"occurrenceCount\": {occurrences},");
    }
    if !grouped.is_empty() {
        let grouped: Vec<_> = grouped
            .iter()
            .map(|(id, n)| format!("{{ \"id\": {}, \"count\": {n} }}", json_str(id)))
            .collect();
        let _ = writeln!(
            s,
            "          \"properties\": {{ \"sanGrouped\": [{}] }},",
            grouped.join(", ")
        );
    }
    if !r.id.is_empty() {
        let _ = writeln!(
            s,
            "          \"partialFingerprints\": {{ {}: {} }},",
            json_str(FINGERPRINT_KEY),
            json_str(&r.id)
        );
    }
    s.push_str(
        "          \"locations\": [\n            {\n              \"physicalLocation\": {\n",
    );
    let _ = writeln!(s, "                \"artifactLocation\": {artifact},");
    let _ = writeln!(
        s,
        "                \"region\": {{ \"startLine\": {start_line}, \"startColumn\": {start_column}, \"endLine\": {end_line}, \"endColumn\": {end_column} }}"
    );
    s.push_str("              }\n            }\n          ]\n");
    s.push_str("        }");
}

/// The run's `properties`: the kinds of target that were analyzed
/// (`sanTargets`) and how many findings have each identifier in each
/// (`sanCounts`, see [`tally`]), those left out of the results included.
/// `--baseline` compares these; no path or message is in them.
fn push_counts(s: &mut String, targets: &[Target]) {
    let kinds: BTreeSet<&str> = targets.iter().map(|t| t.kind.as_str()).collect();
    let kinds: Vec<String> = kinds.into_iter().map(json_str).collect();
    let entries: Vec<_> = tally(targets)
        .into_iter()
        .filter(|(id, _)| !id.is_empty())
        .map(|(id, by_kind)| {
            let by_kind: Vec<String> = by_kind
                .into_iter()
                .map(|(kind, n)| {
                    format!(
                        "{}: {{ \"count\": {}, \"errors\": {}, \"silent\": {}, \"reported\": {} }}",
                        json_str(&kind),
                        n.count,
                        n.errors,
                        n.silent,
                        n.reported
                    )
                })
                .collect();
            format!(
                "        {{ \"id\": {}, \"targets\": {{ {} }} }}",
                json_str(&id),
                by_kind.join(", ")
            )
        })
        .collect();
    let entries = if entries.is_empty() {
        String::new()
    } else {
        format!("\n{}\n      ", entries.join(",\n"))
    };
    let _ = writeln!(
        s,
        "      \"properties\": {{ \"sanTargets\": [{}], \"sanCounts\": [{entries}] }},",
        kinds.join(", ")
    );
}

/// `use_after_free` → `UseAfterFree` (SARIF `reportingDescriptor.name`).
fn pascal_case(id: &str) -> String {
    id.split('_')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let mut c = p.chars();
            match c.next() {
                Some(f) => f.to_ascii_uppercase().to_string() + c.as_str(),
                None => String::new(),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests;
