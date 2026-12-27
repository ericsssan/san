//! `cargo san --baseline`: report what a scan found that an earlier SARIF log
//! does not have. Reporting only: findings never change the exit status.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::Read as _;
use std::path::Path;

use san_sarif::{Level, Record, SourceScope, Tally, Target, printable};

/// Larger than any real log; a bigger baseline is not read.
const MAX_BYTES: u64 = 64 << 20;

/// The findings with one identifier at one location.
#[derive(Debug, Default)]
struct Site {
    error: bool,
    count: usize,
}

/// Identifier and location to what is there. It only picks which of several
/// like findings to print as the new one: findings are compared by the counts.
type Sites = BTreeMap<(String, String), Site>;

fn location(uri: &str, region: [u64; 4]) -> String {
    let [a, b, c, d] = region;
    format!("{uri}:{a}:{b}:{c}:{d}")
}

/// The findings of an earlier run.
#[derive(Debug, Default)]
pub struct Baseline {
    counts: BTreeMap<String, Tally>,
    sites: Sites,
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
        let counts = run["properties"]["sanCounts"]
            .as_array()
            .ok_or("it does not count its findings (`sanCounts`); record it again")?;
        let mut baseline = Baseline::default();
        for entry in counts {
            let (Some(id), Some(count), Some(errors)) =
                (entry["id"].as_str(), entry["count"].as_u64(), entry["errors"].as_u64())
            else {
                return Err("`sanCounts` is malformed".into());
            };
            baseline.counts.insert(id.into(), Tally { count: count as usize, errors: errors as usize });
        }
        for result in results {
            let Some(id) = result["partialFingerprints"][san_sarif::FINGERPRINT_KEY].as_str() else {
                continue;
            };
            let place = &result["locations"][0]["physicalLocation"];
            let region = ["startLine", "startColumn", "endLine", "endColumn"]
                .map(|k| place["region"][k].as_u64().unwrap_or_default());
            let uri = place["artifactLocation"]["uri"].as_str().unwrap_or_default();
            let at = location(uri, region);
            let site = baseline.sites.entry((id.into(), at.clone())).or_default();
            site.error |= result["level"] == "error";
            site.count += result["occurrenceCount"].as_u64().unwrap_or(1) as usize;
            // Hidden findings about the same code share the result.
            for grouped in result["properties"]["sanGrouped"].as_array().into_iter().flatten() {
                let Some(id) = grouped["id"].as_str() else { continue };
                let site = baseline.sites.entry((id.into(), at.clone())).or_default();
                site.count += grouped["count"].as_u64().unwrap_or(1) as usize;
            }
        }
        if run["invocations"][0]["executionSuccessful"] != true {
            baseline.problems.push(
                "the baseline is from an incomplete scan, so old findings may count as new".into(),
            );
        }
        Ok(baseline)
    }

    /// The report on `targets`, given the targets that were checked and why
    /// this scan is incomplete, if it is.
    fn compare(
        &self,
        targets: &[Target],
        scope: &SourceScope,
        checked: &[String],
        incomplete: &[String],
    ) -> String {
        // This scan's findings by identifier and location, with a record to
        // print for each.
        let records = san_sarif::group(targets);
        let mut now: BTreeMap<&str, BTreeMap<String, (Site, &Record, String)>> = BTreeMap::new();
        for (r, n) in &records {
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
            let (site, shown, _) = now
                .entry(&r.id)
                .or_default()
                .entry(at)
                .or_insert_with(|| (Site::default(), r, file));
            let error = r.level == Level::Error;
            // Prefer printing the record that is an error.
            if error && !site.error {
                *shown = r;
            }
            site.error |= error;
            site.count += n;
        }

        let tallies = san_sarif::tally(targets);
        // Printed findings first, so that a hidden one about the same code
        // can be left to the entry already chosen for it.
        let printed: BTreeSet<&str> =
            records.iter().filter(|(r, _)| !r.hidden).map(|(r, _)| r.id.as_str()).collect();
        let mut ids: Vec<&String> = tallies.keys().collect();
        ids.sort_by_key(|id| !printed.contains(id.as_str()));

        let mut out = String::new();
        let (mut new, mut raised, mut known) = (0, 0, 0);
        let mut chosen: Vec<&Record> = Vec::new();
        for id in ids {
            let tally = tallies[id];
            let before = self.counts.get(id).copied().unwrap_or_default();
            let mut extra = tally.count.saturating_sub(before.count);
            let mut worse = tally.errors.saturating_sub(before.errors);
            new += extra;
            let covered =
                |r: &Record| r.hidden && chosen.iter().any(|c| san_sarif::same_code(c, r));
            // Which of several like findings is the new one is a guess: take
            // those already covered by another entry, then the locations the
            // baseline lacks, then those with more findings than it had.
            let mut order: Vec<_> = now.get(id.as_str()).into_iter().flatten().collect();
            order.sort_by_key(|(at, (site, r, _))| {
                let known = match self.sites.get(&(id.clone(), (*at).clone())) {
                    None => 0,
                    Some(b) if site.count > b.count || (site.error && !b.error) => 1,
                    Some(_) => 2,
                };
                (!covered(r), known)
            });
            let mut reported = 0;
            let mut picked = Vec::new();
            for (_, (site, r, file)) in order {
                let (status, n) = if extra > 0 {
                    let n = extra.min(site.count);
                    extra -= n;
                    if site.error {
                        worse = worse.saturating_sub(n);
                    }
                    ("new", n)
                } else if worse > 0 && site.error {
                    let n = worse.min(site.count);
                    worse -= n;
                    reported += n;
                    ("now an error", n)
                } else {
                    continue;
                };
                // The same code is already printed: one entry, counted once.
                if covered(r) {
                    if status == "new" {
                        new -= n;
                    }
                    continue;
                }
                picked.push(*r);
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
                if before.count > 0 && tally.count > before.count {
                    let _ = writeln!(
                        out,
                        "      {} finding(s) have this identifier, {} in the baseline",
                        tally.count, before.count
                    );
                }
                for line in r.detail.lines() {
                    let _ = writeln!(out, "      {}", printable(line));
                }
            }
            chosen.extend(picked);
            raised += reported;
            let kept = tally.count.min(before.count);
            known += kept - reported.min(kept);
        }
        let absent: usize = (self.counts.iter())
            .map(|(id, old)| old.count.saturating_sub(tallies.get(id).map_or(0, |t| t.count)))
            .sum();
        let _ = writeln!(
            out,
            "san: {new} new finding(s), {raised} raised to error, {known} already in the baseline, \
             {absent} in the baseline but not found by this scan"
        );
        for problem in &self.problems {
            let _ = writeln!(out, "san: {problem}");
        }
        let checked: BTreeSet<&String> = checked.iter().collect();
        if !checked.is_empty() {
            let list: Vec<String> = checked.iter().map(|t| printable(t)).collect();
            let _ = writeln!(out, "san: checked: {}", list.join(", "));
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

pub fn report(
    baseline: &Baseline,
    targets: &[Target],
    scope: &SourceScope,
    checked: &[String],
    incomplete: Vec<String>,
) {
    eprint!("{}", baseline.compare(targets, scope, checked, &incomplete));
    // A green job must not read as a finished scan.
    if !incomplete.is_empty() && std::env::var_os("GITHUB_ACTIONS").is_some() {
        println!("::warning title=san::scan incomplete, see the job log");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The report on `records`, all of one target.
    fn compare(baseline: &Baseline, records: &[Record], incomplete: &[String]) -> String {
        baseline.compare(&[records.to_vec()], &scope(), &[], incomplete)
    }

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
            hidden: false,
        }
    }

    /// The baseline is read back from a log san itself wrote.
    #[test]
    fn reports_only_what_the_baseline_lacks() {
        let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let old = [
            record(&file, "kept", Level::Warning),
            record(&file, "gone", Level::Warning),
            record(&file, "worse", Level::Warning),
        ];
        let baseline = logged(&old);
        let now = [
            record(&file, "kept", Level::Warning),
            record(&file, "added", Level::Warning),
            record(&file, "worse", Level::Error),
        ];
        let report = compare(&baseline, &now, &[]);
        assert!(report.contains("1 new finding(s), 1 raised to error, 1 already"), "{report}");
        assert!(report.contains("1 in the baseline but not found"), "{report}");
        assert!(report.contains("new: warning [san::r] Cargo.toml:1:1 added"), "{report}");
        assert!(report.contains("verify: x"), "{report}");
        assert!(!report.contains("kept"), "{report}");
        assert!(report.ends_with("san: scan complete\n"), "{report}");

        let report = compare(&baseline, &now, &["broke".into()]);
        assert!(report.contains("scan INCOMPLETE"), "{report}");
    }

    fn scope() -> SourceScope {
        SourceScope::new(Path::new(env!("CARGO_MANIFEST_DIR")))
    }

    fn logged(records: &[Record]) -> Baseline {
        let targets = [records.to_vec()];
        let (log, _) = san_sarif::render_sarif(&targets, &scope(), &Default::default());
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
        let report = compare(&baseline, &[first.clone(), twin.clone()], &[]);
        assert!(report.contains("1 new finding(s), 0 raised to error, 1 already"), "{report}");
        assert!(report.contains("new: warning [san::r] Cargo.toml:9:1 a"), "{report}");
        assert!(report.contains("2 finding(s) have this identifier, 1 in"), "{report}");
        let report = compare(&logged(&[first.clone(), twin]), &[first], &[]);
        assert!(report.contains("1 in the baseline but not found"), "{report}");
    }

    /// Copies at one position count; targets that each find them do not add up.
    #[test]
    fn copies_count_once_per_target() {
        let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let a = record(&file, "a", Level::Warning);
        let one = vec![a.clone()];
        let two = vec![a.clone(), a.clone()];
        let report = |old: &[Target], new: &[Target]| {
            let (log, _) = san_sarif::render_sarif(old, &scope(), &Default::default());
            Baseline::parse(&log).unwrap().compare(new, &scope(), &[], &[])
        };
        let both = [one.clone(), one.clone()];
        let same = report(std::slice::from_ref(&one), &both);
        assert!(same.contains("0 new finding(s), 0 raised to error, 1 already"), "{same}");
        let more = report(&both, std::slice::from_ref(&two));
        assert!(more.contains("1 new finding(s), 0 raised to error, 1 already"), "{more}");
        let fewer = report(&[one.clone(), two.clone()], std::slice::from_ref(&one));
        assert!(fewer.contains("1 in the baseline but not found"), "{fewer}");
    }

    #[test]
    fn a_copy_raised_to_error_is_reported() {
        let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let warning = record(&file, "a", Level::Warning);
        let error = record(&file, "a", Level::Error);
        let baseline = logged(&[warning.clone(), warning.clone()]);
        let report = compare(&baseline, &[warning, error], &[]);
        assert!(report.contains("0 new finding(s), 1 raised to error, 1 already"), "{report}");
        assert!(report.contains("now an error: error [san::r]"), "{report}");
    }

    /// Hidden from the compiler output, but not from the comparison.
    #[test]
    fn a_new_hidden_finding_is_printed() {
        let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let mut hidden = record(&file, "a", Level::Warning);
        hidden.hidden = true;
        let report = compare(&Baseline::default(), std::slice::from_ref(&hidden), &[]);
        assert!(report.contains("new: warning [san::r] Cargo.toml:1:1 a"), "{report}");
        let report = compare(&logged(std::slice::from_ref(&hidden)), &[hidden], &[]);
        assert!(report.contains("0 new finding(s), 0 raised to error, 1 already"), "{report}");
    }

    #[test]
    fn a_hidden_finding_about_printed_code_is_not_printed_twice() {
        let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let shown = record(&file, "shown", Level::Warning);
        let mut hidden = record(&file, "backstop", Level::Warning);
        hidden.hidden = true;
        let both = [shown.clone(), hidden.clone()];
        let report = compare(&Baseline::default(), &both, &[]);
        assert!(report.contains("1 new finding(s)"), "{report}");
        assert!(!report.contains("backstop"), "{report}");
        let report = compare(&logged(&both), &both, &[]);
        assert!(report.contains("0 new finding(s), 0 raised to error, 2 already"), "{report}");
        // The printed one is known and only the call under the hidden one is new.
        let report = compare(&logged(&[shown]), &both, &[]);
        assert!(report.contains("new: warning [san::r] Cargo.toml:1:1 backstop"), "{report}");
    }

    #[test]
    fn the_checked_targets_are_named() {
        let checked = ["demo (lib)".to_string(), "demo (lib)".to_string()];
        let report = Baseline::default().compare(&[], &scope(), &checked, &[]);
        assert!(report.contains("san: checked: demo (lib)\nsan: scan complete\n"), "{report}");
    }

    #[test]
    fn findings_left_out_of_the_log_are_compared() {
        let outside = record(Path::new("/no/such/gen.rs"), "a", Level::Warning);
        let unlocated = record(Path::new(""), "b", Level::Warning);
        let report = compare(&Baseline::default(), &[outside.clone(), unlocated.clone()], &[]);
        assert!(report.contains("2 new finding(s)"), "{report}");
        assert!(report.contains("/no/such/gen.rs:1:1 a"), "{report}");
        assert!(report.contains("(no source file):1:1 b"), "{report}");
        let report = compare(&logged(&[outside.clone(), unlocated.clone()]), &[outside, unlocated], &[]);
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
        let mut r = record(&file, "a", Level::Warning);
        r.message = "x\u{1b}[2J\r\n::error::y".into();
        r.detail = "fact: \u{202e}z\u{7} a ###[stop-commands]x ##[add-mask]y".into();
        let report = compare(&Baseline::default(), &[r], &[]);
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
            r#"{"runs":[{"results":[],"properties":{"sanCounts":[]},
                "invocations":[{"executionSuccessful":false}]}]}"#,
        )
        .unwrap();
        assert_eq!(incomplete.problems.len(), 1);
        let uncounted = Baseline::parse(r#"{"runs":[{"results":[]}]}"#).unwrap_err();
        assert!(uncounted.contains("sanCounts"), "{uncounted}");
    }
}
