//! End-to-end test for `cargo san --deps`: audits the fixture workspace in
//! `tests/deps_fixture` (see its README) and checks the table, the SARIF
//! log, `--direct`, `--dep`, and that the build cannot see the caller's
//! environment.
//!
//! Like `sarif_e2e.rs`, it needs the `san-driver` binary next to
//! `cargo-san` and is skipped when it is missing, unless `SAN_E2E_REQUIRED`
//! is set (as in CI).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn san_driver() -> Option<PathBuf> {
    let driver = Path::new(env!("CARGO_BIN_EXE_cargo-san")).with_file_name("san-driver");
    driver.exists().then_some(driver)
}

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let dest = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &dest);
        } else {
            fs::copy(entry.path(), dest).unwrap();
        }
    }
}

/// A fresh copy of the fixture with san's pinned toolchain file at its root.
fn fixture(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = std::env::temp_dir().join(format!(
        "cargo-san-deps-e2e-{tag}-{}-{nanos}",
        std::process::id()
    ));
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/deps_fixture");
    copy_dir(&src, &base);
    // Same pinned nightly as san itself, so the driver's rustc libs match.
    let toolchain = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rust-toolchain.toml");
    fs::copy(toolchain, base.join("rust-toolchain.toml")).unwrap();
    // Canonical, so it matches the paths cargo reports (macOS: /private/tmp).
    fs::canonicalize(base).unwrap()
}

fn cargo_san(base: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_cargo-san"))
        .arg("san")
        .args(args)
        .current_dir(base.join("app"))
        // Must not reach the dependencies' build scripts (unsafe-dep's
        // build.rs panics if it does).
        .env("SAN_E2E_SECRET", "hunter2")
        .output()
        .unwrap()
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// Table rows (`#  crate  version ...`) as their crate names, in rank order.
fn ranked_crates(out: &str) -> Vec<String> {
    out.lines()
        .skip_while(|l| !l.starts_with("#  crate"))
        .skip(1)
        .map_while(|l| {
            let mut cols = l.split_whitespace();
            let rank = cols.next()?;
            rank.parse::<u32>().ok()?;
            cols.next().map(str::to_string)
        })
        .collect()
}

/// `(dependency, uri, startLine, startColumn)` of every `box_from_raw` result
/// that has a location.
fn box_from_raw_results(log: &serde_json::Value) -> Vec<(String, String, u64, u64)> {
    let mut v: Vec<_> = log["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["ruleId"] == "box_from_raw" && r.get("locations").is_some())
        .map(|r| {
            let loc = &r["locations"][0]["physicalLocation"];
            assert_eq!(
                loc["artifactLocation"]["uriBaseId"].as_str().unwrap(),
                r["properties"]["dependency"]
                    .as_str()
                    .unwrap()
                    .replace('@', "-"),
            );
            (
                r["properties"]["dependency"].as_str().unwrap().to_string(),
                loc["artifactLocation"]["uri"].as_str().unwrap().to_string(),
                loc["region"]["startLine"].as_u64().unwrap(),
                loc["region"]["startColumn"].as_u64().unwrap(),
            )
        })
        .collect();
    v.sort();
    v
}

#[test]
fn deps_mode_end_to_end() {
    if san_driver().is_none() {
        assert!(
            std::env::var_os("SAN_E2E_REQUIRED").is_none(),
            "SAN_E2E_REQUIRED is set but san-driver is not built"
        );
        eprintln!("skipping: san-driver not built next to cargo-san (run `cargo build` first)");
        return;
    }
    let base = fixture("all");
    let sarif = base.join("reports/deps.sarif");

    // Full audit.
    let out = cargo_san(&base, &["--deps", "--sarif", sarif.to_str().unwrap()]);
    let (text, err) = (stdout(&out), stderr(&out));
    assert!(
        out.status.success(),
        "cargo san --deps failed:\n{text}\n{err}"
    );
    assert!(!err.contains("SAN_E2E_SECRET leaked"), "{err}");

    let crates = ranked_crates(&text);
    for name in ["unsafe-dep", "inner-dep", "pm"] {
        assert!(
            crates.contains(&name.to_string()),
            "{name} missing:\n{text}"
        );
    }
    // The workspace itself is not audited, and the safe dependency is only
    // summarized.
    assert!(!crates.contains(&"app".to_string()), "{text}");
    assert!(
        text.contains("more with no unsafe code and no findings: safe-dep 1.0.0 (forbids unsafe)"),
        "{text}"
    );
    // Dependencies with findings rank above the proc macro's (if any).
    let pos = |n: &str| crates.iter().position(|c| c == n).unwrap();
    assert!(pos("unsafe-dep") < pos("pm"), "{crates:?}");
    let pm_row = text.lines().find(|l| l.contains(" pm ")).unwrap();
    assert!(
        pm_row.contains("build") && pm_row.contains("proc-macro"),
        "{pm_row}"
    );
    assert!(
        text.contains("unsafe-dep 0.1.0 (path dependency):\n")
            && text.contains("src/lib.rs:7:14  [san::box_from_raw]"),
        "{text}"
    );

    // The finding in build-script output (OUT_DIR/gen.rs) is reported, by
    // file name only, and the run warns that build code can forge results.
    assert!(
        text.contains("<outside the package>/gen.rs:2:14  [san::box_from_raw]"),
        "{text}"
    );
    assert!(!text.contains(base.to_str().unwrap()), "local path printed");
    assert!(err.contains("can forge or hide its results"), "{err}");

    let log_text = fs::read_to_string(&sarif).unwrap();
    assert!(
        !log_text.contains(base.to_str().unwrap()),
        "local path leaked into the log"
    );
    assert!(!log_text.contains("file://"), "absolute URI in log");
    let log: serde_json::Value = serde_json::from_str(&log_text).unwrap();
    let run = &log["runs"][0];
    assert_eq!(run["automationDetails"]["id"], "san-deps/");
    assert_eq!(run["invocations"][0]["executionSuccessful"], true);
    assert_eq!(
        box_from_raw_results(&log),
        [
            ("inner-dep@0.3.0".into(), "src/lib.rs".into(), 3, 14),
            ("unsafe-dep@0.1.0".into(), "src/lib.rs".into(), 7, 14),
        ]
    );
    let results = run["results"].as_array().unwrap();
    assert!(results.iter().all(|r| r["partialFingerprints"][san_sarif::FINGERPRINT_KEY]
        .as_str()
        .is_some_and(|id| id.starts_with("san1-"))));
    assert!(
        results
            .iter()
            .all(|r| r["properties"]["dependency"] != "app@0.1.0"),
        "workspace finding reported"
    );
    let unlocated: Vec<_> = results
        .iter()
        .filter(|r| r.get("locations").is_none())
        .map(|r| (r["ruleId"].as_str(), r["properties"]["dependency"].as_str()))
        .collect();
    assert_eq!(
        unlocated,
        [(Some("box_from_raw"), Some("unsafe-dep@0.1.0"))],
        "generated-code finding"
    );
    let deps = run["properties"]["dependencies"].as_array().unwrap();
    let dep = |name: &str| deps.iter().find(|d| d["name"] == name).unwrap();
    assert_eq!(dep("pm")["kind"], "build");
    assert_eq!(dep("pm")["procMacro"], true);
    assert_eq!(dep("unsafe-dep")["kind"], "normal");
    assert!(dep("unsafe-dep")["unsafe"]["total"].as_u64().unwrap() >= 2);
    assert_eq!(dep("safe-dep")["unsafe"]["total"], 0);
    assert_eq!(dep("safe-dep")["unsafe"]["forbidsUnsafe"], true);

    // A second run re-analyzes instead of reusing cargo's cache.
    let again_path = base.join("reports/again.sarif");
    let again = cargo_san(&base, &["--deps", "--sarif", again_path.to_str().unwrap()]);
    assert!(again.status.success(), "{}", stderr(&again));
    let again: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(again_path).unwrap()).unwrap();
    assert_eq!(again["runs"][0]["results"], run["results"]);

    // --direct leaves out the transitive inner-dep.
    let direct = cargo_san(&base, &["--deps", "--direct"]);
    assert!(direct.status.success(), "{}", stderr(&direct));
    let crates = ranked_crates(&stdout(&direct));
    assert!(crates.contains(&"unsafe-dep".to_string()), "{crates:?}");
    assert!(!crates.contains(&"inner-dep".to_string()), "{crates:?}");

    // --dep picks named crates only.
    let one = cargo_san(&base, &["--dep", "inner-dep@0.3.0"]);
    assert!(one.status.success(), "{}", stderr(&one));
    assert_eq!(ranked_crates(&stdout(&one)), ["inner-dep"]);

    // A transitive dependency is not a direct one: an error, not an empty run.
    let not_direct = cargo_san(&base, &["--dep", "inner-dep", "--direct"]);
    assert_eq!(not_direct.status.code(), Some(2), "{}", stderr(&not_direct));
    assert!(
        stderr(&not_direct).contains("not a direct dependency"),
        "{}",
        stderr(&not_direct)
    );

    let bad = cargo_san(&base, &["--dep", "no-such-crate"]);
    assert_eq!(bad.status.code(), Some(2), "{}", stderr(&bad));
    assert!(
        stderr(&bad).contains("matches no package"),
        "{}",
        stderr(&bad)
    );

    // The user's own target dir is left alone: the audit builds elsewhere.
    assert!(base.join("app/target/san-deps").is_dir());
    assert!(!base.join("app/target/debug").exists());

    let _ = fs::remove_dir_all(&base);
}
