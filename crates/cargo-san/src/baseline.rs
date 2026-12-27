//! `cargo san --baseline`: report what a scan found that an earlier SARIF log
//! does not have. Reporting only; the caller exits 0.

use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;
use std::path::Path;

use san_sarif::{Level, Record, SourceScope, printable};

/// The findings of an earlier run.
#[derive(Debug, Default)]
pub struct Baseline {
    /// Identifier to level.
    findings: HashMap<String, String>,
    /// Why the comparison can't be trusted to be complete.
    problems: Vec<String>,
}

impl Baseline {
    pub fn read(path: &Path) -> Baseline {
        std::fs::read_to_string(path)
            .map_err(|e| e.to_string())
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
        for result in results {
            match result["partialFingerprints"][san_sarif::FINGERPRINT_KEY].as_str() {
                Some(id) => {
                    let level = result["level"].as_str().unwrap_or_default();
                    baseline.findings.insert(id.to_string(), level.to_string());
                }
                None => unidentified += 1,
            }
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
        let mut out = String::new();
        let mut seen = BTreeSet::new();
        let (mut new, mut raised, mut known, mut outside) = (0, 0, 0, 0);
        for r in records {
            let Some(file) = scope.relative(&r.path) else {
                outside += 1;
                continue;
            };
            // The same finding from two targets (lib and its tests).
            if !seen.insert(r.id.as_str()) {
                continue;
            }
            let status = match self.findings.get(&r.id) {
                None => {
                    new += 1;
                    "new"
                }
                Some(before) if r.level == Level::Error && before != "error" => {
                    raised += 1;
                    "now an error"
                }
                Some(_) => {
                    known += 1;
                    continue;
                }
            };
            let _ = writeln!(
                out,
                "{status}: {} [san::{}] {}:{}:{} {}\n    {}",
                r.level.as_sarif(),
                r.rule_id,
                printable(&file),
                r.start_line,
                r.start_column,
                r.id,
                printable(&r.message)
            );
            for line in r.detail.lines() {
                let _ = writeln!(out, "      {}", printable(line));
            }
        }
        let absent = self.findings.keys().filter(|id| !seen.contains(id.as_str())).count();
        let _ = writeln!(
            out,
            "san: {new} new finding(s), {raised} raised to error, {known} already in the baseline, \
             {absent} in the baseline but not found by this scan"
        );
        if outside > 0 {
            let _ = writeln!(
                out,
                "san: {outside} finding(s) outside the repository were not compared"
            );
        }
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
