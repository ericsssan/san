//! End-to-end test for `cargo san --sarif`: analyzes a throwaway crate that
//! lives in a subdirectory of a git repository and checks the SARIF log.
//!
//! Needs the `san-driver` binary next to `cargo-san` (run `cargo build`
//! first); the test is skipped with a notice when it is missing, because
//! `cargo test` alone does not build other packages' binaries.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const LIB_RS: &str = r#"
macro_rules! reclaim {
    ($p:expr) => {
        unsafe { Box::from_raw($p) }
    };
}

pub fn from_stack_ptr() -> Box<i32> {
    let x: i32 = 42;
    unsafe { Box::from_raw(&x as *const i32 as *mut i32) }
}

pub fn via_macro(p: *mut u8) -> Box<u8> {
    reclaim!(p)
}
"#;

fn san_driver() -> Option<PathBuf> {
    let driver = Path::new(env!("CARGO_BIN_EXE_cargo-san")).with_file_name("san-driver");
    driver.exists().then_some(driver)
}

fn temp_dir() -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("cargo-san-e2e-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_sarif(repo: &Path, out: &Path) -> serde_json::Value {
    let status = Command::new(env!("CARGO_BIN_EXE_cargo-san"))
        .arg("san")
        .args(["--manifest-path", "crates/demo/Cargo.toml", "--sarif"])
        .arg(out)
        .current_dir(repo)
        .status()
        .unwrap();
    assert!(status.success(), "cargo san failed: {status}");
    let text = fs::read_to_string(out).unwrap();
    serde_json::from_str(&text).unwrap()
}

#[test]
fn sarif_output_end_to_end() {
    if san_driver().is_none() {
        eprintln!("skipping: san-driver not built next to cargo-san (run `cargo build` first)");
        return;
    }

    let repo = temp_dir();
    let krate = repo.join("crates/demo");
    fs::create_dir_all(krate.join("src")).unwrap();
    fs::write(
        krate.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[workspace]\n",
    )
    .unwrap();
    fs::write(krate.join("src/lib.rs"), LIB_RS).unwrap();
    // Same pinned nightly as san itself, so the driver's rustc libs match.
    let toolchain = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rust-toolchain.toml");
    fs::copy(toolchain, repo.join("rust-toolchain.toml")).unwrap();
    let git = Command::new("git")
        .arg("init")
        .arg("-q")
        .arg(&repo)
        .status();
    assert!(git.is_ok_and(|s| s.success()), "git init failed");

    let log = run_sarif(&repo, &repo.join("reports/san.sarif"));
    assert_eq!(log["version"], "2.1.0");
    let run = &log["runs"][0];
    assert_eq!(run["tool"]["driver"]["name"], "san");
    let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
    let results = run["results"].as_array().unwrap();

    let mut lines = Vec::new();
    for r in results.iter().filter(|r| r["ruleId"] == "box_from_raw") {
        let idx = r["ruleIndex"].as_u64().unwrap() as usize;
        assert_eq!(rules[idx]["id"], "box_from_raw");
        assert!(!r["message"]["text"].as_str().unwrap().is_empty());
        let loc = &r["locations"][0]["physicalLocation"];
        // Relative to the git root, not the crate or the current directory.
        assert_eq!(loc["artifactLocation"]["uri"], "crates/demo/src/lib.rs");
        assert_eq!(loc["artifactLocation"]["uriBaseId"], "%SRCROOT%");
        lines.push((
            loc["region"]["startLine"].as_u64().unwrap(),
            loc["region"]["startColumn"].as_u64().unwrap(),
        ));
    }
    lines.sort();
    // `Box::from_raw` in the macro body (line 4) and in `from_stack_ptr`
    // (line 10, column 14 = just after `    unsafe { `).
    assert!(
        lines.contains(&(10, 14)),
        "box_from_raw locations: {lines:?}"
    );
    assert!(
        lines.iter().any(|&(l, _)| l == 4),
        "macro finding missing: {lines:?}"
    );

    // A second run must re-analyze instead of reusing cargo's cache.
    let again = run_sarif(&repo, &repo.join("reports/again.sarif"));
    assert_eq!(again["runs"][0]["results"], run["results"]);

    fs::remove_dir_all(&repo).unwrap();
}
