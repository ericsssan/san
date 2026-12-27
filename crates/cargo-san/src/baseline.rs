//! `cargo san --baseline`: report what a scan found that an earlier SARIF log
//! does not have. Reporting only: findings never change the exit status.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::Read as _;
use std::path::Path;

use san_sarif::{Level, Record, SourceScope, printable};

/// Larger than any real log; a bigger baseline is not read.
const MAX_BYTES: u64 = 64 << 20;

/// The findings with one identifier at one location.
#[derive(Debug, Default)]
struct Site {
    error: bool,
    /// Keys of the macro expansions there; empty outside macros.
    uses: BTreeSet<String>,
}

impl Site {
    fn count(&self) -> usize {
        self.uses.len().max(1)
    }
}

/// Identifier to location to what is there. Identifiers repeat across targets
/// and `cfg`s, so findings are counted rather than looked up.
type Findings = BTreeMap<String, BTreeMap<String, Site>>;

fn location(uri: &str, region: [u64; 4]) -> String {
    let [a, b, c, d] = region;
    format!("{uri}:{a}:{b}:{c}:{d}")
}

/// The findings of an earlier run.
#[derive(Debug, Default)]
pub struct Baseline {
    findings: Findings,
    /// Why the comparison can't be trusted to be complete.
    problems: Vec<String>,
}

impl Baseline {
    pub fn read(path: &Path) -> Baseline {
        read_log(path)
            .and_then(|text| Baseline::parse(&text))
            .unwrap_or_else(|e| Baseline {
                problems: vec![format!(
                    "could not read the baseline {}, so every finding counts as new: {e}",
                    path.display()
                )],
                ..Baseline::default()
            })
    }

    fn parse(text: &str) -> Result<Baseline, String> {
        let log: serde_json::Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
        let run = &log["runs"][0];
        let results = run["results"].as_array().ok_or("not a SARIF log")?;
        let mut baseline = Baseline::default();
        let mut unidentified = 0;
        let mut add = |id: &str, at: String, level: &serde_json::Value, uses: &serde_json::Value| {
            let site = baseline.findings.entry(id.into()).or_default().entry(at).or_default();
            site.error |= level == "error";
            let uses = uses.as_array().into_iter().flatten();
            site.uses.extend(uses.filter_map(|u| u.as_str().map(str::to_string)));
        };
        for result in results {
            let Some(id) = result["partialFingerprints"][san_sarif::FINGERPRINT_KEY].as_str() else {
                unidentified += 1;
                continue;
            };
            let place = &result["locations"][0]["physicalLocation"];
            let region = ["startLine", "startColumn", "endLine", "endColumn"]
                .map(|k| place["region"][k].as_u64().unwrap_or_default());
            let uri = place["artifactLocation"]["uri"].as_str().unwrap_or_default();
            add(id, location(uri, region), &result["level"], &result["properties"]["sanUses"]);
        }
        let omitted = run["properties"]["sanOmitted"].as_array();
        for (n, entry) in omitted.into_iter().flatten().enumerate() {
            let id = entry["id"].as_str().ok_or("not a SARIF log")?;
            add(id, format!("omitted {n}"), &entry["level"], &entry["uses"]);
        }
        if unidentified > 0 {
            baseline.problems.push(format!(
                "{unidentified} baseline finding(s) have no identifier; record the baseline again"
            ));
        }
        if run["invocations"][0]["executionSuccessful"] != true {
            baseline.problems.push(
                "the baseline is from an incomplete scan, so old findings may count as new".into(),
            );
        }
        Ok(baseline)
    }

    /// The report on `records`, given why this scan is incomplete, if it is.
    fn compare(&self, records: &[Record], scope: &SourceScope, incomplete: &[String]) -> String {
        // This scan's findings, with a record to print for each location.
        let mut now = Findings::new();
        let mut shown: BTreeMap<(&str, String), (&Record, String)> = BTreeMap::new();
        for r in records {
            let (file, at) = match scope.relative(&r.path) {
                Some(file) => {
                    let region = [r.start_line, r.start_column, r.end_line, r.end_column];
                    let at = location(&san_sarif::encode_uri_path(&file), region.map(u64::from));
                    (file, at)
                }
                None => {
                    let path = match r.path.to_string_lossy() {
                        p if p.is_empty() => "(no source file)".into(),
                        p => p.into_owned(),
                    };
                    let at = format!("{path}:{}:{}", r.start_line, r.start_column);
                    (path, at)
                }
            };
            let site = now.entry(r.id.clone()).or_default().entry(at.clone()).or_default();
            let error = r.level == Level::Error;
            // Prefer printing the record that is an error.
            if error >= site.error {
                shown.insert((r.id.as_str(), at), (r, file));
            }
            site.error |= error;
            site.uses.extend(r.uses.iter().cloned());
        }

        let mut out = String::new();
        let (mut new, mut raised, mut known) = (0, 0, 0);
        let none = BTreeMap::new();
        for (id, sites) in &now {
            let old = self.findings.get(id).unwrap_or(&none);
            let total = |s: &BTreeMap<String, Site>| s.values().map(Site::count).sum::<usize>();
            let errors = |s: &BTreeMap<String, Site>| {
                s.values().filter(|s| s.error).map(Site::count).sum::<usize>()
            };
            let (count, before) = (total(sites), total(old));
            let mut extra = count.saturating_sub(before);
            let mut worse = errors(sites).saturating_sub(errors(old));
            new += extra;
            // Which of several like findings is the new one is a guess: take
            // the locations the baseline lacks first, then those with more
            // uses than it had.
            let mut order: Vec<_> = sites.iter().collect();
            order.sort_by_key(|(at, site)| match old.get(*at) {
                None => 0,
                Some(b) if site.count() > b.count() || (site.error && !b.error) => 1,
                Some(_) => 2,
            });
            let mut reported = 0;
            for (at, site) in order {
                let status = if extra > 0 {
                    let n = extra.min(site.count());
                    extra -= n;
                    if site.error {
                        worse = worse.saturating_sub(n);
                    }
                    "new"
                } else if worse > 0 && site.error {
                    let n = worse.min(site.count());
                    worse -= n;
                    reported += n;
                    "now an error"
                } else {
                    continue;
                };
                let (r, file) = &shown[&(id.as_str(), at.clone())];
                let _ = writeln!(
                    out,
                    "{status}: {} [san::{}] {}:{}:{} {}\n    {}",
                    r.level.as_sarif(),
                    r.rule_id,
                    printable(file),
                    r.start_line,
                    r.start_column,
                    r.id,
                    printable(&r.message)
                );
                if before > 0 && count > before {
                    let _ = writeln!(
                        out,
                        "      {count} finding(s) or macro use(s) have this identifier, \
                         {before} in the baseline"
                    );
                }
                for line in r.detail.lines() {
                    let _ = writeln!(out, "      {}", printable(line));
                }
            }
            raised += reported;
            known += count.min(before) - reported.min(count.min(before));
        }
        let absent: usize = (self.findings.iter())
            .map(|(id, old)| {
                let count = |s: &BTreeMap<String, Site>| s.values().map(Site::count).sum::<usize>();
                count(old).saturating_sub(now.get(id).map_or(0, count))
            })
            .sum();
        let _ = writeln!(
            out,
            "san: {new} new finding(s), {raised} raised to error, {known} already in the baseline, \
             {absent} in the baseline but not found by this scan"
        );
        for problem in &self.problems {
            let _ = writeln!(out, "san: {problem}");
        }
        if incomplete.is_empty() {
            out.push_str("san: scan complete\n");
        } else {
            out.push_str(
                "san: scan INCOMPLETE: findings may be missing, and a finding not found is not \
                 known to be fixed\n",
            );
            for reason in incomplete {
                let _ = writeln!(out, "san:   {reason}");
            }
        }
        out
    }
}

/// The text of the baseline, if it is a regular file of a sane size: a pipe or
/// a device would block or never end.
fn read_log(path: &Path) -> Result<String, String> {
    let meta = std::fs::metadata(path).map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err("not a regular file".into());
    }
    let too_big = || format!("larger than {} MiB", MAX_BYTES >> 20);
    if meta.len() > MAX_BYTES {
        return Err(too_big());
    }
    let mut text = String::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_BYTES + 1).read_to_string(&mut text))
        .map_err(|e| e.to_string())?;
    if text.len() as u64 > MAX_BYTES {
        return Err(too_big());
    }
    Ok(text)
}

pub fn report(baseline: &Baseline, records: &[Record], scope: &SourceScope, incomplete: Vec<String>) {
    eprint!("{}", baseline.compare(records, scope, &incomplete));
    // A green job must not read as a finished scan.
    if !incomplete.is_empty() && std::env::var_os("GITHUB_ACTIONS").is_some() {
        println!("::warning title=san::scan incomplete, see the job log");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(path: &Path, id: &str, level: Level) -> Record {
        Record {
            path: path.to_path_buf(),
            start_line: 1,
            start_column: 1,
            end_line: 1,
            end_column: 2,
            rule_id: "r".into(),
            level,
            message: "m".into(),
            id: id.into(),
            detail: "verify: x".into(),
            uses: Vec::new(),
        }
    }

    /// The baseline is read back from a log san itself wrote.
    #[test]
    fn reports_only_what_the_baseline_lacks() {
        let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let scope = SourceScope::new(Path::new(env!("CARGO_MANIFEST_DIR")));
        let old = [
            record(&file, "kept", Level::Warning),
            record(&file, "gone", Level::Warning),
            record(&file, "worse", Level::Warning),
        ];
        let (log, _) = san_sarif::render_sarif(&old, &scope, &Default::default());
        let baseline = Baseline::parse(&log).unwrap();
        let now = [
            record(&file, "kept", Level::Warning),
            record(&file, "added", Level::Warning),
            record(&file, "worse", Level::Error),
        ];
        let report = baseline.compare(&now, &scope, &[]);
        assert!(report.contains("1 new finding(s), 1 raised to error, 1 already"), "{report}");
        assert!(report.contains("1 in the baseline but not found"), "{report}");
        assert!(report.contains("new: warning [san::r] Cargo.toml:1:1 added"), "{report}");
        assert!(report.contains("verify: x"), "{report}");
        assert!(!report.contains("kept"), "{report}");
        assert!(report.ends_with("san: scan complete\n"), "{report}");

        let report = baseline.compare(&now, &scope, &["broke".into()]);
        assert!(report.contains("scan INCOMPLETE"), "{report}");
    }

    fn scope() -> SourceScope {
        SourceScope::new(Path::new(env!("CARGO_MANIFEST_DIR")))
    }

    fn logged(records: &[Record]) -> Baseline {
        let (log, _) = san_sarif::render_sarif(records, &scope(), &Default::default());
        Baseline::parse(&log).unwrap()
    }

    /// A `cfg(test)` copy of a known call has the same identifier.
    #[test]
    fn a_second_location_with_a_known_identifier_is_new() {
        let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let first = record(&file, "a", Level::Warning);
        let mut twin = first.clone();
        twin.start_line = 9;
        twin.end_line = 9;
        let baseline = logged(std::slice::from_ref(&first));
        // The same location from a second target is one finding.
        let report = baseline.compare(&[first.clone(), first.clone()], &scope(), &[]);
        assert!(report.contains("0 new finding(s), 0 raised to error, 1 already"), "{report}");
        let report = baseline.compare(&[first.clone(), twin.clone()], &scope(), &[]);
        assert!(report.contains("1 new finding(s), 0 raised to error, 1 already"), "{report}");
        assert!(report.contains("new: warning [san::r] Cargo.toml:9:1 a"), "{report}");
        let report = logged(&[first.clone(), twin]).compare(&[first], &scope(), &[]);
        assert!(report.contains("1 in the baseline but not found"), "{report}");
    }

    #[test]
    fn a_new_use_of_a_macro_finding_is_new() {
        let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let with = |uses: &[&str]| {
            let mut r = record(&file, "a", Level::Warning);
            r.uses = uses.iter().map(|u| u.to_string()).collect();
            r
        };
        let baseline = logged(&[with(&["x"])]);
        let report = baseline.compare(&[with(&["x", "y"])], &scope(), &[]);
        assert!(report.contains("1 new finding(s), 0 raised to error, 1 already"), "{report}");
        // Two targets, each with its own use.
        let report = baseline.compare(&[with(&["x"]), with(&["y"])], &scope(), &[]);
        assert!(report.contains("1 new finding(s)"), "{report}");
    }

    #[test]
    fn findings_left_out_of_the_log_are_compared() {
        let outside = record(Path::new("/no/such/gen.rs"), "a", Level::Warning);
        let unlocated = record(Path::new(""), "b", Level::Warning);
        let report = Baseline::default().compare(&[outside.clone(), unlocated.clone()], &scope(), &[]);
        assert!(report.contains("2 new finding(s)"), "{report}");
        assert!(report.contains("/no/such/gen.rs:1:1 a"), "{report}");
        assert!(report.contains("(no source file):1:1 b"), "{report}");
        let report = logged(&[outside.clone(), unlocated.clone()]).compare(&[outside, unlocated], &scope(), &[]);
        assert!(report.contains("0 new finding(s), 0 raised to error, 2 already"), "{report}");
    }

    #[test]
    fn only_a_regular_file_of_sane_size_is_a_baseline() {
        let dir = Baseline::read(Path::new(env!("CARGO_MANIFEST_DIR")));
        assert!(dir.problems[0].contains("not a regular file"), "{:?}", dir.problems);
        let big = std::env::temp_dir().join(format!("san-big-baseline-{}", std::process::id()));
        std::fs::File::create(&big).unwrap().set_len(MAX_BYTES + 1).unwrap();
        let read = Baseline::read(&big);
        std::fs::remove_file(&big).unwrap();
        assert!(read.problems[0].contains("larger than 64 MiB"), "{:?}", read.problems);
    }

    #[test]
    fn quoted_source_cannot_drive_the_terminal() {
        let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let scope = SourceScope::new(Path::new(env!("CARGO_MANIFEST_DIR")));
        let mut r = record(&file, "a", Level::Warning);
        r.message = "x\u{1b}[2J\r\n::error::y".into();
        r.detail = "fact: \u{202e}z\u{7} a ###[stop-commands]x ##[add-mask]y".into();
        let report = Baseline::default().compare(&[r], &scope, &[]);
        let raw = |c: char| c != '\n' && (c.is_control() || c == '\u{202e}');
        assert!(!report.chars().any(raw), "{report:?}");
        assert!(!report.contains("##["), "{report}");
        assert!(!report.lines().any(|l| l.trim_start().starts_with("::")), "{report}");
    }

    #[test]
    fn unusable_baselines_are_reported() {
        let missing = Baseline::read(Path::new("no/such/file.sarif"));
        assert!(missing.problems[0].contains("every finding counts as new"));
        let incomplete = Baseline::parse(
            r#"{"runs":[{"results":[{}],"invocations":[{"executionSuccessful":false}]}]}"#,
        )
        .unwrap();
        assert_eq!(incomplete.problems.len(), 2);
    }
}
