//! `cargo san --baseline`: report what a scan found that an earlier SARIF log
//! does not have. It is reporting only, unless `--fail-on-new` asks for new
//! high-confidence findings to fail the run.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::Read as _;
use std::path::Path;

use san_sarif::{Level, Record, SourceScope, Tallies, Tally, Target, printable};

/// Larger than any real log; a bigger baseline is not read.
const MAX_BYTES: u64 = 64 << 20;

/// The findings with one identifier at one location.
#[derive(Debug, Default)]
struct Site {
    error: bool,
    count: usize,
    /// Those only a comparison shows, not part of `count`.
    silent: usize,
}

/// The rules whose errors fail `--fail-on-new`: safety contracts that report an
/// error only when the call's arguments provably break them. Other rules can
/// report an error for code that is valid.
const GATED_RULES: &[&str] = &["char_from_u32_unchecked", "ctlz_nonzero", "unchecked_cast"];

/// What a comparison does not see, printed with every report.
const LIMITS: &str = "findings are compared by identifier, so one that replaces an identical \
    one is not seen; identical copies of an item under different cfgs, each compiled by a \
    different target of the same kind, count once; unsafe calls inside macro expansions that no \
    rule reports, code that was not compiled and branches the \
    compiler drops as unreachable are not seen; in constant and static initializers \
    only unsafe calls are compared";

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
    counts: Tallies,
    /// The kinds of target the run analyzed.
    kinds: BTreeSet<String>,
    sites: Sites,
    /// Why the comparison can't be trusted to be complete.
    problems: Vec<String>,
    /// There was no log to compare with.
    unread: bool,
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
                unread: true,
                ..Baseline::default()
            })
    }

    fn parse(text: &str) -> Result<Baseline, String> {
        let log: serde_json::Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
        let run = &log["runs"][0];
        let results = run["results"].as_array().ok_or("not a SARIF log")?;
        let properties = &run["properties"];
        let (Some(counts), Some(kinds)) =
            (properties["sanCounts"].as_array(), properties["sanTargets"].as_array())
        else {
            return Err("it does not count its findings by target (`sanCounts`, `sanTargets`); \
                        record it again"
                .into());
        };
        let malformed = || "`sanCounts` or `sanTargets` is malformed".to_string();
        let mut baseline = Baseline::default();
        for kind in kinds {
            baseline.kinds.insert(kind.as_str().ok_or_else(malformed)?.into());
        }
        for entry in counts {
            let id = entry["id"].as_str().ok_or_else(malformed)?;
            let by_kind = baseline.counts.entry(id.into()).or_default();
            for (kind, n) in entry["targets"].as_object().ok_or_else(malformed)? {
                let field = |k: &str| n[k].as_u64().map(|n| n as usize).ok_or_else(malformed);
                let tally = Tally {
                    count: field("count")?,
                    errors: field("errors")?,
                    silent: field("silent")?,
                    reported: field("reported")?,
                };
                by_kind.insert(kind.clone(), tally);
            }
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
            let n = result["occurrenceCount"].as_u64().unwrap_or(1) as usize;
            site.count = site.count.saturating_add(n);
            // Hidden findings about the same code share the result.
            for grouped in result["properties"]["sanGrouped"].as_array().into_iter().flatten() {
                let Some(id) = grouped["id"].as_str() else { continue };
                let site = baseline.sites.entry((id.into(), at.clone())).or_default();
                let n = grouped["count"].as_u64().unwrap_or(1) as usize;
                site.count = site.count.saturating_add(n);
            }
        }
        if run["invocations"][0]["executionSuccessful"] != true {
            baseline.problems.push(
                "the baseline is from an incomplete scan, so old findings may count as new".into(),
            );
        }
        Ok(baseline)
    }

    /// Whether a log was read, so that "new" means something.
    pub fn was_read(&self) -> bool {
        !self.unread
    }

    /// The contract violations that `targets` have and the baseline lacks:
    /// new findings and warnings that became errors. Counted from the numbers
    /// per identifier and kind of target alone, not from what the report picks
    /// to list.
    pub fn new_high_confidence(&self, targets: &[Target]) -> usize {
        // The identifier covers the rule.
        let gated: BTreeSet<&str> = (targets.iter().flat_map(|t| &t.records))
            .filter(|r| GATED_RULES.contains(&r.rule_id.as_str()))
            .map(|r| r.id.as_str())
            .collect();
        (san_sarif::tally(targets).iter())
            .filter(|(id, _)| gated.contains(id.as_str()))
            .map(|(id, by_kind)| {
                let before = |kind| {
                    let tally = self.counts.get(id).and_then(|k| k.get(kind));
                    tally.map_or(0, |t| t.errors)
                };
                (by_kind.iter())
                    .map(|(kind, n)| n.errors.saturating_sub(before(kind)))
                    .max()
                    .unwrap_or(0)
            })
            .fold(0, usize::saturating_add)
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
            // Print a record that a plain run has over a silent one, and an
            // error over the rest.
            let error = r.level == Level::Error;
            if !r.silent && (shown.silent || (error && !site.error)) {
                *shown = r;
            }
            if r.silent {
                site.silent = site.silent.saturating_add(*n);
            } else {
                site.error |= error;
                site.count = site.count.saturating_add(*n);
            }
        }

        let tallies = san_sarif::tally(targets);
        let kinds: BTreeSet<&str> = targets.iter().map(|t| t.kind.as_str()).collect();
        // Printed findings first, so that a hidden one about the same code
        // can be left to the entry already chosen for it.
        let printed: BTreeSet<&str> = (records.iter())
            .filter(|(r, _)| !r.hidden && !r.silent)
            .map(|(r, _)| r.id.as_str())
            .collect();
        let mut ids: Vec<&String> = tallies.keys().collect();
        ids.sort_by_key(|id| !printed.contains(id.as_str()));

        let mut report = Listing::default();
        let mut known = 0_usize;
        // Silent findings last: an entry printed for the same code covers them.
        for silent in [false, true] {
            for &id in &ids {
                // Each kind of target is compared with its own earlier numbers:
                // a new copy in one must not hide behind another's.
                let (mut extra, mut worse, mut quiet) = (0, 0, 0);
                for (kind, n) in &tallies[id] {
                    let before = (self.counts.get(id).and_then(|k| k.get(kind)))
                        .copied()
                        .unwrap_or_default();
                    extra = extra.max(n.count.saturating_sub(before.count));
                    worse = worse.max(n.errors.saturating_sub(before.errors));
                    // One that was reported and is now quiet is not new.
                    let quieted = before.count.saturating_sub(n.count);
                    quiet = quiet.max(n.silent.saturating_sub(before.silent.saturating_add(quieted)));
                }
                let most = |all: Option<&BTreeMap<String, Tally>>| {
                    (all.into_iter().flatten()).fold(Tally::default(), |a, (_, &b)| a.max(b))
                };
                let (tally, before) = (most(tallies.get(id)), most(self.counts.get(id)));
                if silent {
                    extra = quiet;
                    worse = 0;
                }
                // Which of several like findings is the new one is a guess:
                // take those already covered by another entry, then the
                // locations the baseline lacks, then those with more findings
                // than it had.
                let mut order: Vec<_> = now.get(id.as_str()).into_iter().flatten().collect();
                order.sort_by_key(|(at, (site, r, _))| {
                    let known = match self.sites.get(&(id.clone(), (*at).clone())) {
                        None => 0,
                        Some(b) if site.count > b.count || (site.error && !b.error) => 1,
                        Some(_) => 2,
                    };
                    (report.free_at(r) == 0 || !(r.hidden || r.silent), known)
                });
                let (mut listed, mut reraised) = (0_usize, 0_usize);
                for (_, (site, r, file)) in order {
                    let there = if silent { site.silent } else { site.count };
                    let (status, n) = if extra > 0 {
                        let n = extra.min(there);
                        extra -= n;
                        if site.error {
                            worse = worse.saturating_sub(n);
                        }
                        (Status::New, n)
                    } else if worse > 0 && site.error {
                        let n = worse.min(there);
                        worse -= n;
                        (Status::Raised, n)
                    } else {
                        continue;
                    };
                    // The same code is already listed: one entry, counted once.
                    let covered = if silent || r.hidden { report.cover(r, n) } else { 0 };
                    let n = n - covered;
                    if n == 0 {
                        continue;
                    }
                    match status {
                        Status::New => listed = listed.saturating_add(n),
                        Status::Raised => reraised = reraised.saturating_add(n),
                    }
                    report.entry(status, r, file, n, silent);
                    if before.count > 0 && tally.count > before.count {
                        let _ = writeln!(
                            report.out,
                            "      {} finding(s) have this identifier, {} in the baseline",
                            tally.count, before.count
                        );
                    }
                    for line in r.detail.lines() {
                        let _ = writeln!(report.out, "      {}", printable(line));
                    }
                }
                if !silent {
                    let kept = tally.reported.saturating_sub(listed).min(before.reported);
                    known = known.saturating_add(kept.saturating_sub(reraised));
                }
            }
        }
        let absent: usize = (self.counts.iter())
            .map(|(id, old)| {
                let reported = |k: Option<&BTreeMap<String, Tally>>| {
                    k.into_iter().flatten().map(|(_, n)| n.reported).max().unwrap_or(0)
                };
                reported(Some(old)).saturating_sub(reported(tallies.get(id)))
            })
            .fold(0, usize::saturating_add);
        let Listing { mut out, new, raised, .. } = report;
        let _ = writeln!(
            out,
            "san: {new} new finding(s), {raised} raised to error, {known} already in the baseline, \
             {absent} in the baseline but not found by this scan"
        );
        let _ = writeln!(out, "san: {LIMITS}");
        let unchecked: Vec<String> = (kinds.iter())
            .filter(|k| !self.kinds.is_empty() && !self.kinds.contains(**k))
            .map(|k| printable(k))
            .collect();
        if !unchecked.is_empty() {
            let _ = writeln!(
                out,
                "san: the baseline did not check these kinds of target, so what they report \
                 counts as new: {}",
                unchecked.join(", ")
            );
        }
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

#[derive(Clone, Copy)]
enum Status {
    New,
    Raised,
}

/// The entries of a report and their totals.
#[derive(Default)]
struct Listing<'a> {
    out: String,
    new: usize,
    raised: usize,
    /// The printed findings listed, with the number of copies of each that
    /// does not stand for a hidden or silent one yet.
    free: Vec<(&'a Record, usize)>,
}

impl<'a> Listing<'a> {
    /// The listed copies about exactly the code of `r` that can stand for it.
    fn free_at(&self, r: &Record) -> usize {
        let at = self.free.iter().filter(|(c, _)| san_sarif::same_code(c, r));
        at.fold(0, |sum, &(_, n)| sum.saturating_add(n))
    }

    /// Let listed copies stand for up to `n` findings about the code of `r`,
    /// one each, and return how many.
    fn cover(&mut self, r: &Record, n: usize) -> usize {
        let mut left = n;
        for (c, free) in &mut self.free {
            if san_sarif::same_code(c, r) {
                let taken = left.min(*free);
                *free -= taken;
                left -= taken;
            }
        }
        n - left
    }

    fn entry(&mut self, status: Status, r: &'a Record, file: &str, n: usize, silent: bool) {
        let status = match status {
            Status::New => {
                self.new = self.new.saturating_add(n);
                "new"
            }
            Status::Raised => {
                self.raised = self.raised.saturating_add(n);
                "now an error"
            }
        };
        if !(r.hidden || r.silent) {
            self.free.push((r, n));
        }
        let _ = writeln!(
            self.out,
            "{status}: {} [san::{}] {}:{}:{} {}\n    {}",
            r.level.as_sarif(),
            r.rule_id,
            printable(file),
            r.start_line,
            r.start_column,
            r.id,
            printable(&r.message)
        );
        if n > 1 {
            let _ = writeln!(self.out, "      counted {n} times: made that often here");
        }
        if silent {
            let _ = writeln!(
                self.out,
                "      a run without --baseline does not report this call"
            );
        }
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
    incomplete: &[String],
) {
    eprint!("{}", baseline.compare(targets, scope, checked, incomplete));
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
        baseline.compare(&[lib(records)], &scope(), &[], incomplete)
    }

    fn target(kind: &str, records: &[Record]) -> Target {
        Target { kind: kind.into(), unit: String::new(), records: records.to_vec() }
    }

    fn lib(records: &[Record]) -> Target {
        target("lib", records)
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
            silent: false,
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
        let targets = [lib(records)];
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
        let one = lib(std::slice::from_ref(&a));
        let two = lib(&[a.clone(), a.clone()]);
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
    fn only_new_contract_violations_are_high_confidence() {
        let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let gated = |level| {
            let mut r = record(&file, "a", level);
            r.rule_id = "ctlz_nonzero".into();
            r
        };
        let error = gated(Level::Error);
        let warning = gated(Level::Warning);
        let new = |old: &[Record], now: &[Record]| logged(old).new_high_confidence(&[lib(now)]);
        assert_eq!(new(&[], std::slice::from_ref(&error)), 1);
        assert_eq!(new(&[], std::slice::from_ref(&warning)), 0);
        assert_eq!(new(std::slice::from_ref(&error), std::slice::from_ref(&error)), 0);
        assert_eq!(new(std::slice::from_ref(&warning), std::slice::from_ref(&error)), 1);
        assert_eq!(new(std::slice::from_ref(&error), &[error.clone(), error.clone()]), 1);
        // Fixed here, still there in the baseline: nothing new.
        assert_eq!(new(std::slice::from_ref(&error), &[]), 0);
        for rule in ["env_set_var", "raw_fd", "union_wrong_field", "unreachable_unchecked"] {
            let mut other = error.clone();
            other.rule_id = rule.into();
            assert_eq!(new(&[], &[other]), 0, "{rule}");
        }
        // A kind of target the baseline did not build has nothing to compare with.
        let test = [target("lib test", std::slice::from_ref(&error))];
        assert_eq!(logged(std::slice::from_ref(&error)).new_high_confidence(&test), 1);
        assert!(logged(&[]).was_read());
        assert!(!Baseline::read(Path::new("/no/such/log")).was_read());
    }

    #[test]
    fn every_gated_rule_is_a_contract_rule() {
        let contracts = include_str!("../../san/contracts/std.toml");
        for rule in GATED_RULES {
            assert!(contracts.contains(&format!("\nrule = \"{rule}\"\n")), "{rule}");
        }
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
        // One entry in the log, so one finding in every total.
        assert!(report.contains("0 new finding(s), 0 raised to error, 1 already"), "{report}");
        let report = compare(&logged(&both), &[], &[]);
        assert!(report.contains("0 already in the baseline, 1 in the baseline but not"), "{report}");
        // The printed one is known and only the call under the hidden one is new.
        let report = compare(&logged(&[shown]), &both, &[]);
        assert!(report.contains("new: warning [san::r] Cargo.toml:1:1 backstop"), "{report}");
    }

    #[test]
    fn totals_count_what_is_listed() {
        let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let pair = |level| {
            let shown = record(&file, "shown", level);
            let mut hidden = record(&file, "backstop", level);
            hidden.hidden = true;
            [shown, hidden]
        };
        let report = compare(&logged(&pair(Level::Warning)), &pair(Level::Error), &[]);
        assert!(report.contains("0 new finding(s), 1 raised to error, 0 already"), "{report}");
        assert_eq!(report.matches("now an error: ").count(), 1, "{report}");
        // A second hidden copy has no printed finding to go with.
        let [shown, hidden] = pair(Level::Warning);
        let report = compare(&Baseline::default(), &[shown, hidden.clone(), hidden], &[]);
        assert!(report.contains("2 new finding(s)"), "{report}");
        assert_eq!(report.matches("new: ").count(), 2, "{report}");
    }

    /// Two different calls about one piece of code, as two `include!`s of a
    /// file make, are two findings, printed or not.
    #[test]
    fn calls_about_the_same_code_count_one_each() {
        let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let call = |id, silent, hidden| {
            let mut r = record(&file, id, Level::Warning);
            (r.silent, r.hidden) = (silent, hidden);
            r
        };
        let quiet = [call("a", true, false), call("b", true, false)];
        let report = compare(&Baseline::default(), &quiet, &[]);
        assert!(report.contains("2 new finding(s)"), "{report}");
        // One printed finding stands for one of them.
        let printed = call("p", false, false);
        let all = [printed.clone(), quiet[0].clone(), quiet[1].clone()];
        let report = compare(&Baseline::default(), &all, &[]);
        assert!(report.contains("2 new finding(s)"), "{report}");
        let both = [printed, call("a", false, true), call("b", false, true)];
        let report = compare(&Baseline::default(), &both, &[]);
        assert!(report.contains("2 new finding(s)"), "{report}");
        let report = compare(&logged(&both), &both, &[]);
        assert!(report.contains("0 new finding(s), 0 raised to error, 2 already"), "{report}");
    }

    #[test]
    fn a_new_release_copy_of_a_test_only_finding_is_new() {
        let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let in_test = record(&file, "a", Level::Warning);
        let mut release = in_test.clone();
        (release.start_line, release.end_line) = (9, 9);
        let test_only = [lib(&[]), target("lib test", std::slice::from_ref(&in_test))];
        let both = [
            lib(std::slice::from_ref(&release)),
            target("lib test", std::slice::from_ref(&in_test)),
        ];
        let logged = |targets: &[Target]| {
            let (log, _) = san_sarif::render_sarif(targets, &scope(), &Default::default());
            Baseline::parse(&log).unwrap()
        };
        let report = logged(&test_only).compare(&both, &scope(), &[], &[]);
        assert!(report.contains("1 new finding(s)"), "{report}");
        assert!(report.contains("new: warning [san::r] Cargo.toml:9:1 a"), "{report}");
        assert!(!report.contains("did not check"), "{report}");
        let report = logged(&both).compare(&both, &scope(), &[], &[]);
        assert!(report.contains("0 new finding(s)"), "{report}");
        // Nothing is known about a kind of target the baseline never built.
        let report = logged(&test_only[1..]).compare(&both, &scope(), &[], &[]);
        assert!(report.contains("1 new finding(s)"), "{report}");
        assert!(report.contains("did not check these kinds of target"), "{report}");
        assert!(report.contains("counts as new: lib\n"), "{report}");
    }

    #[test]
    fn silent_calls_are_compared() {
        let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let reported = record(&file, "a", Level::Note);
        let mut silent = reported.clone();
        silent.silent = true;
        let run = |old: &Record, new: &Record| {
            compare(&logged(std::slice::from_ref(old)), std::slice::from_ref(new), &[])
        };
        let mut other = silent.clone();
        other.id = "b".into();
        let report = run(&silent, &other);
        assert!(report.contains("1 new finding(s), 0 raised to error, 0 already"), "{report}");
        assert!(report.contains("new: note [san::r] Cargo.toml:1:1 b"), "{report}");
        assert!(report.contains("does not report this call"), "{report}");
        // Losing what quieted it is new; gaining it is not.
        assert!(run(&silent, &reported).contains("1 new finding(s)"));
        let report = run(&reported, &silent);
        assert!(report.contains("0 new finding(s), 0 raised to error, 0 already"), "{report}");
        assert!(report.contains("1 in the baseline but not found"), "{report}");
        assert!(run(&silent, &silent).contains("0 new finding(s)"));
        let (log, _) = san_sarif::render_sarif(&[lib(&[silent])], &scope(), &Default::default());
        assert!(log.contains("\"results\": []"), "{log}");
    }

    #[test]
    fn every_report_says_what_is_not_seen() {
        let report = compare(&logged(&[]), &[], &[]);
        assert!(report.contains("unsafe calls inside macro expansions"), "{report}");
        assert!(report.contains("under different cfgs"), "{report}");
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
    fn huge_counts_do_not_overflow() {
        let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let records = [
            record(&file, "a", Level::Warning),
            record(&file, "b", Level::Warning),
        ];
        let (log, _) = san_sarif::render_sarif(&[lib(&records)], &scope(), &Default::default());
        let mut log: serde_json::Value = serde_json::from_str(&log).unwrap();
        let run = &mut log["runs"][0];
        for entry in run["properties"]["sanCounts"].as_array_mut().unwrap() {
            for field in ["count", "errors", "silent", "reported"] {
                entry["targets"]["lib"][field] = u64::MAX.into();
            }
        }
        // The same result twice adds its counts up.
        let results = run["results"].as_array_mut().unwrap();
        for result in results.iter_mut() {
            result["occurrenceCount"] = u64::MAX.into();
        }
        results.extend(results.clone());
        let baseline = Baseline::parse(&log.to_string()).unwrap();
        let report = compare(&baseline, &records, &[]);
        assert!(report.contains("0 new finding(s)"), "{report}");
        assert!(compare(&baseline, &[], &[]).contains("in the baseline but not found"));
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
            r#"{"runs":[{"results":[],"properties":{"sanTargets":[],"sanCounts":[]},
                "invocations":[{"executionSuccessful":false}]}]}"#,
        )
        .unwrap();
        assert_eq!(incomplete.problems.len(), 1);
        let uncounted = Baseline::parse(r#"{"runs":[{"results":[]}]}"#).unwrap_err();
        assert!(uncounted.contains("sanCounts"), "{uncounted}");
        // Counts that are not kept by target cannot be compared.
        let untargeted = r#"{"runs":[{"results":[],"properties":{"sanCounts":[]}}]}"#;
        assert!(Baseline::parse(untargeted).unwrap_err().contains("sanTargets"));
    }
}
