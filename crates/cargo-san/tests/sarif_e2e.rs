//! End-to-end test for `cargo san --sarif`: analyzes a throwaway crate that
//! lives in a subdirectory of a git repository and checks the SARIF log.
//!
//! Needs the `san-driver` binary next to `cargo-san` (run `cargo build`
//! first); the test is skipped with a notice when it is missing (unless
//! `SAN_E2E_REQUIRED` is set, as in CI), because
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

pub fn via_dep_macro(p: *mut u16) -> Box<u16> {
    outside_dep::ext_reclaim!(p)
}

include!(concat!(env!("OUT_DIR"), "/gen.rs"));
"#;

/// Build script that generates code into OUT_DIR (inside cargo's target dir,
/// i.e. under the repo root but not in git), like bindgen or prost.
const BUILD_RS: &str = r#"
fn main() {
    let out = std::env::var("OUT_DIR").unwrap();
    std::fs::write(
        format!("{out}/gen.rs"),
        "pub fn generated(p: *mut u32) -> Box<u32> {\n    unsafe { Box::from_raw(p) }\n}\n",
    )
    .unwrap();
}
"#;

/// A path dependency that lives outside the git repository and exports a
/// macro whose expansion contains the flagged call.
const DEP_LIB_RS: &str = r#"
#[macro_export]
macro_rules! ext_reclaim {
    ($p:expr) => {
        unsafe { Box::from_raw($p) }
    };
}
"#;

fn san_driver() -> Option<PathBuf> {
    let driver = Path::new(env!("CARGO_BIN_EXE_cargo-san")).with_file_name("san-driver");
    driver.exists().then_some(driver)
}

/// A fresh directory per call: tests run in parallel in one process, so the
/// pid and clock alone can collide.
fn temp_dir(tag: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "cargo-san-e2e-{tag}-{}-{n}-{nanos}",
        std::process::id()
    ));
    fs::create_dir(&dir).unwrap();
    dir
}

/// Run `cargo san --sarif`; returns the parsed log and cargo-san's stderr.
fn run_sarif(repo: &Path, out: &Path) -> (serde_json::Value, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_cargo-san"))
        .arg("san")
        .args(["--manifest-path", "crates/demo/Cargo.toml", "--sarif"])
        .arg(out)
        .current_dir(repo)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        output.status.success(),
        "cargo san failed: {}\n{stderr}",
        output.status
    );
    let text = fs::read_to_string(out).unwrap();
    (serde_json::from_str(&text).unwrap(), stderr)
}

#[test]
fn sarif_output_end_to_end() {
    if san_driver().is_none() {
        // CI sets this so a missing driver fails the build instead of
        // silently skipping the test.
        assert!(
            std::env::var_os("SAN_E2E_REQUIRED").is_none(),
            "SAN_E2E_REQUIRED is set but san-driver is not built"
        );
        eprintln!("skipping: san-driver not built next to cargo-san (run `cargo build` first)");
        return;
    }

    let base = temp_dir("output");
    let repo = base.join("repo");
    let dep = base.join("outside_dep");
    fs::create_dir_all(dep.join("src")).unwrap();
    fs::write(
        dep.join("Cargo.toml"),
        "[package]\nname = \"outside_dep\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(dep.join("src/lib.rs"), DEP_LIB_RS).unwrap();
    let krate = repo.join("crates/demo");
    fs::create_dir_all(krate.join("src")).unwrap();
    fs::write(
        krate.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n\
         [dependencies]\noutside_dep = { path = \"../../../outside_dep\" }\n\n[workspace]\n",
    )
    .unwrap();
    fs::write(krate.join("src/lib.rs"), LIB_RS).unwrap();
    fs::write(krate.join("build.rs"), BUILD_RS).unwrap();
    // Same pinned nightly as san itself, so the driver's rustc libs match.
    let toolchain = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rust-toolchain.toml");
    fs::copy(toolchain, repo.join("rust-toolchain.toml")).unwrap();
    let git = Command::new("git")
        .arg("init")
        .arg("-q")
        .arg(&repo)
        .status();
    assert!(git.is_ok_and(|s| s.success()), "git init failed");

    let (log, stderr) = run_sarif(&repo, &repo.join("reports/san.sarif"));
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
    // `Box::from_raw` in the local macro body (line 4), in `from_stack_ptr`
    // (line 10, column 14 = just after `    unsafe { `), and the dependency
    // macro mapped back to its call site inside the repo (line 18).
    assert!(
        lines.contains(&(10, 14)),
        "box_from_raw locations: {lines:?}"
    );
    assert!(
        lines.iter().any(|&(l, _)| l == 4),
        "macro finding missing: {lines:?}"
    );
    assert!(
        lines.contains(&(18, 5)),
        "dependency macro not mapped to its call site: {lines:?}"
    );
    // No absolute local paths in the log.
    let text = fs::read_to_string(repo.join("reports/san.sarif")).unwrap();
    assert!(!text.contains(base.to_str().unwrap()), "local path leaked");
    assert!(!text.contains("file://"), "absolute URI in log");
    // The finding in the build script's generated OUT_DIR/gen.rs (under the
    // repo root, but in cargo's gitignored target dir) is left out and counted.
    assert!(!text.contains("target/"), "target dir file in log");
    assert!(
        stderr.contains("gen.rs:2:14"),
        "generated finding not analyzed:\n{stderr}"
    );
    assert!(
        stderr.contains("left 1 finding(s) out of the SARIF log"),
        "{stderr}"
    );
    assert_eq!(lines.len(), 3, "box_from_raw results: {lines:?}");

    // A second run must re-analyze instead of reusing cargo's cache.
    let (again, _) = run_sarif(&repo, &repo.join("reports/again.sarif"));
    assert_eq!(again["runs"][0]["results"], run["results"]);

    fs::remove_dir_all(&base).unwrap();
}

/// The analyzed repo's `.cargo/config.toml` can force `SAN_SARIF_DIR` to
/// another directory for rustc (`[env]` with `force = true`), so the driver's
/// records never reach cargo-san. That must fail the run, not produce a clean
/// log with zero results.
#[test]
fn redirected_findings_dir_fails_the_run() {
    if san_driver().is_none() {
        assert!(
            std::env::var_os("SAN_E2E_REQUIRED").is_none(),
            "SAN_E2E_REQUIRED is set but san-driver is not built"
        );
        eprintln!("skipping: san-driver not built next to cargo-san (run `cargo build` first)");
        return;
    }

    let base = temp_dir("redirect");
    let repo = base.join("repo");
    let elsewhere = base.join("elsewhere");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join(".cargo")).unwrap();
    fs::create_dir_all(&elsewhere).unwrap();
    fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"sneaky\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[workspace]\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/lib.rs"),
        "pub fn f() -> Box<i32> {\n    let x = 1;\n    unsafe { Box::from_raw(&x as *const i32 as *mut i32) }\n}\n",
    )
    .unwrap();
    fs::write(
        repo.join(".cargo/config.toml"),
        format!(
            "[env]\nSAN_SARIF_DIR = {{ value = {:?}, force = true }}\n",
            elsewhere.to_str().unwrap()
        ),
    )
    .unwrap();
    let toolchain = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rust-toolchain.toml");
    fs::copy(toolchain, repo.join("rust-toolchain.toml")).unwrap();

    let out = repo.join("san.sarif");
    let output = Command::new(env!("CARGO_BIN_EXE_cargo-san"))
        .args(["san", "--sarif"])
        .arg(&out)
        .current_dir(&repo)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    // The redirect did take effect (records landed elsewhere)...
    assert!(
        fs::read_dir(&elsewhere).unwrap().next().is_some(),
        "[env] redirect had no effect; test is not exercising the attack:\n{stderr}"
    );
    // ...and cargo san notices instead of reporting a clean run.
    assert!(!output.status.success(), "cargo san succeeded:\n{stderr}");
    assert!(
        stderr.contains("left no san findings record") && stderr.contains("`sneaky`"),
        "{stderr}"
    );
    let log: serde_json::Value = serde_json::from_str(&fs::read_to_string(&out).unwrap()).unwrap();
    let inv = &log["runs"][0]["invocations"][0];
    assert_eq!(inv["executionSuccessful"], false);
    assert_eq!(inv["toolExecutionNotifications"][0]["level"], "error");

    fs::remove_dir_all(&base).unwrap();
}

/// A committed git repo whose crate calls a macro from a path dependency
/// outside the repo; `config` becomes its `.cargo/config.toml`. Returns
/// (base dir to clean up, repo dir).
fn tracked_repo_with_dep_macro(tag: &str, config: impl Fn(&Path) -> String) -> (PathBuf, PathBuf) {
    let base = temp_dir(tag);
    let repo = base.join("repo");
    let dep = base.join("outside_dep");
    fs::create_dir_all(dep.join("src")).unwrap();
    fs::write(
        dep.join("Cargo.toml"),
        "[package]\nname = \"outside_dep\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(dep.join("src/lib.rs"), DEP_LIB_RS).unwrap();
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join(".cargo")).unwrap();
    fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n\
         [dependencies]\noutside_dep = { path = \"../outside_dep\" }\n\n[workspace]\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/lib.rs"),
        "pub fn f(p: *mut u16) -> Box<u16> {\n    outside_dep::ext_reclaim!(p)\n}\n",
    )
    .unwrap();
    fs::write(repo.join(".cargo/config.toml"), config(&repo)).unwrap();
    let toolchain = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rust-toolchain.toml");
    fs::copy(toolchain, repo.join("rust-toolchain.toml")).unwrap();
    let git = |args: &[&str]| {
        let status = Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
            .args(args)
            .current_dir(&repo)
            .status()
            .unwrap();
        assert!(status.success(), "git {args:?} failed");
    };
    git(&["init", "-q"]);
    git(&["add", "-A"]);
    git(&["commit", "-qm", "init"]);
    (base, repo)
}

fn require_driver() -> bool {
    if san_driver().is_some() {
        return true;
    }
    assert!(
        std::env::var_os("SAN_E2E_REQUIRED").is_none(),
        "SAN_E2E_REQUIRED is set but san-driver is not built"
    );
    eprintln!("skipping: san-driver not built next to cargo-san (run `cargo build` first)");
    false
}

/// `[build] target-dir = "src"` makes cargo's target dir cover the repo's
/// sources. A finding from a dependency macro must still land on the tracked
/// call site in src/lib.rs instead of falling back to the dependency's file
/// (and being left out).
#[test]
fn repo_chosen_target_dir_cannot_drop_tracked_findings() {
    if !require_driver() {
        return;
    }
    let (base, repo) =
        tracked_repo_with_dep_macro("targetdir", |_| "[build]\ntarget-dir = \"src\"\n".into());
    let (log, stderr) = {
        let out = repo.join("san.sarif");
        let output = Command::new(env!("CARGO_BIN_EXE_cargo-san"))
            .args(["san", "--sarif"])
            .arg(&out)
            .current_dir(&repo)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(output.status.success(), "cargo san failed:\n{stderr}");
        let log: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&out).unwrap()).unwrap();
        (log, stderr)
    };
    let uris: Vec<_> = log["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["ruleId"] == "box_from_raw")
        .map(|r| {
            let loc = &r["locations"][0]["physicalLocation"];
            (
                loc["artifactLocation"]["uri"].as_str().unwrap().to_string(),
                loc["region"]["startLine"].as_u64().unwrap(),
            )
        })
        .collect();
    assert_eq!(uris, [("src/lib.rs".to_string(), 2)], "{stderr}");
    fs::remove_dir_all(&base).unwrap();
}

/// `[env] SAN_SARIF_EXCLUDE = { value = "<repo>/src", force = true }` would
/// tell the driver the sources are excluded; cargo san must notice the
/// driver saw different settings and fail.
#[test]
fn forced_scope_env_fails_the_run() {
    if !require_driver() {
        return;
    }
    let (base, repo) = tracked_repo_with_dep_macro("forcedenv", |repo| {
        format!(
            "[env]\nSAN_SARIF_EXCLUDE = {{ value = {:?}, force = true }}\n",
            repo.join("src").to_str().unwrap()
        )
    });
    let out = repo.join("san.sarif");
    let output = Command::new(env!("CARGO_BIN_EXE_cargo-san"))
        .args(["san", "--sarif"])
        .arg(&out)
        .current_dir(&repo)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "cargo san succeeded:\n{stderr}");
    assert!(
        stderr.contains("saw different SAN_SARIF_* settings") && stderr.contains("`app`"),
        "{stderr}"
    );
    let log: serde_json::Value = serde_json::from_str(&fs::read_to_string(&out).unwrap()).unwrap();
    assert_eq!(
        log["runs"][0]["invocations"][0]["executionSuccessful"],
        false
    );
    fs::remove_dir_all(&base).unwrap();
}

/// Two identical unproven calls, one in a macro, and an impl.
const IDENTITY_RS: &str = r#"
pub struct Buf(Vec<u8>);

impl Buf {
    pub unsafe fn grow(&mut self, n: usize) {
        unsafe {
            self.0.set_len(n);
            self.0.set_len(n);
        }
    }
}

macro_rules! shrink {
    ($v:expr, $n:expr) => {
        unsafe { $v.set_len($n) }
    };
}

pub fn via_macro(v: &mut Vec<u8>, n: usize) {
    shrink!(v, n)
}

pub struct Shared<T>(*mut T);
unsafe impl<T> Send for Shared<T> {}
"#;

/// `(identifier, line, message)` of each result, sorted by line.
fn identities(log: &serde_json::Value) -> Vec<(String, u64, String)> {
    let mut out: Vec<_> = log["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["partialFingerprints"]["sanFindingId/v1"].as_str().unwrap().to_string(),
                r["locations"][0]["physicalLocation"]["region"]["startLine"].as_u64().unwrap(),
                r["message"]["text"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    out.sort_by_key(|r| r.1);
    out
}

#[test]
fn identifiers_survive_line_shifts_and_baseline_reports_new_findings() {
    if !require_driver() {
        return;
    }
    let repo = temp_dir("identity");
    let demo = repo.join("crates/demo");
    fs::create_dir_all(demo.join("src")).unwrap();
    fs::write(
        demo.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.0.0\"\nedition = \"2021\"\n[workspace]\n",
    )
    .unwrap();
    let lib = demo.join("src/lib.rs");
    fs::write(&lib, IDENTITY_RS).unwrap();
    let run = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_cargo-san"))
            .args(["san", "--manifest-path", "crates/demo/Cargo.toml"])
            .args(args)
            .env_remove("GITHUB_ACTIONS")
            .env("CARGO_TERM_COLOR", "never")
            .current_dir(&repo)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        (output.status.success(), stderr)
    };
    let log = |name: &str| -> serde_json::Value {
        serde_json::from_str(&fs::read_to_string(repo.join(name)).unwrap()).unwrap()
    };

    let (ok, stderr) = run(&["--sarif", "base.sarif"]);
    assert!(ok, "{stderr}");
    let base = identities(&log("base.sarif"));
    let ids: std::collections::BTreeSet<_> = base.iter().map(|r| r.0.clone()).collect();
    assert!(base.len() >= 4, "{base:?}");
    // The two identical calls in `grow` share one identifier and are counted.
    assert_eq!(ids.len(), base.len() - 1, "{base:?}");
    let counts = log("base.sarif")["runs"][0]["properties"]["sanCounts"].clone();
    let counts = counts.as_array().unwrap();
    let twice = |c: &serde_json::Value| c["id"] == base[0].0.as_str() && c["targets"]["lib"]["count"] == 2;
    assert!(counts.iter().any(twice), "{counts:?}");
    assert!(
        base.iter().any(|r| r.2.contains("requires `cap`: new_len <= self.capacity()")
            && r.2.contains("verify that")),
        "{base:?}"
    );

    // Unrelated lines and an unrelated impl above: same identifiers.
    let shifted = format!("\n\npub struct Other;\nimpl Other {{}}\n{IDENTITY_RS}");
    fs::write(&lib, &shifted).unwrap();
    let (ok, stderr) = run(&["--sarif", "shifted.sarif", "--baseline", "base.sarif"]);
    assert!(ok, "{stderr}");
    let moved = identities(&log("shifted.sarif"));
    assert_eq!(
        base.iter().map(|r| &r.0).collect::<Vec<_>>(),
        moved.iter().map(|r| &r.0).collect::<Vec<_>>(),
        "{base:?}\n{moved:?}"
    );
    assert_ne!(base[0].1, moved[0].1);
    assert!(stderr.contains("san: 0 new finding(s)"), "{stderr}");
    assert!(stderr.contains("san: scan complete"), "{stderr}");
    assert!(!stderr.contains("warning: [san::"), "{stderr}");

    // A new finding is the only one printed, and the exit status stays 0.
    let added = format!("{shifted}\npub fn fresh(v: &mut Vec<u8>, k: usize) {{ unsafe {{ v.set_len(k) }} }}\n");
    fs::write(&lib, added).unwrap();
    let (ok, stderr) = run(&["--sarif", "added.sarif", "--baseline", "base.sarif"]);
    assert!(ok, "{stderr}");
    assert!(stderr.contains("san: 1 new finding(s)"), "{stderr}");
    assert_eq!(stderr.matches("new: warning [san::").count(), 1, "{stderr}");
    assert!(stderr.contains("new_len = `k`"), "{stderr}");

    // A crate that does not compile is an incomplete scan, not a clean one.
    fs::write(&lib, "pub fn broken() -> u8 { \"\" }\n").unwrap();
    let (ok, stderr) = run(&["--sarif", "broken.sarif", "--baseline", "base.sarif"]);
    assert!(ok, "reporting mode exits 0: {stderr}");
    assert!(stderr.contains("san: scan INCOMPLETE"), "{stderr}");
    assert!(!stderr.contains("scan complete"), "{stderr}");
    assert_eq!(
        log("broken.sarif")["runs"][0]["invocations"][0]["executionSuccessful"],
        false
    );
    // Without a baseline it still fails.
    let (ok, stderr) = run(&["--sarif", "broken.sarif"]);
    assert!(!ok, "{stderr}");

    fs::remove_dir_all(&repo).unwrap();
}

/// Item-like variable names, another use of an unsafe macro, and build-script
/// output must each show up as new.
#[test]
fn baseline_reports_changes_that_keep_an_identifier() {
    if !require_driver() {
        return;
    }
    let repo = temp_dir("baseline");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.0.0\"\nedition = \"2021\"\n[workspace]\n",
    )
    .unwrap();
    let toolchain = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rust-toolchain.toml");
    fs::copy(toolchain, repo.join("rust-toolchain.toml")).unwrap();
    let git = Command::new("git").args(["init", "-q"]).arg(&repo).status();
    assert!(git.is_ok_and(|s| s.success()), "git init failed");
    let generated = |n: u32| {
        format!(
            "fn main() {{\n    let out = std::env::var(\"OUT_DIR\").unwrap();\n    \
             std::fs::write(format!(\"{{out}}/gen.rs\"), \
             \"pub unsafe fn g(v: &mut Vec<u8>) {{ unsafe {{ v.set_len({n}) }} }}\").unwrap();\n}}\n"
        )
    };
    fs::write(repo.join("build.rs"), generated(1)).unwrap();
    let source = |n: u32, extra: &str| {
        format!(
            "macro_rules! shrink {{ ($v:expr) => {{ unsafe {{ $v.set_len(9) }} }} }}\n\
             pub fn one(v: &mut Vec<u8>) {{ shrink!(v) }}\n\
             pub fn cut(impl_vec: &mut Vec<u8>) {{ unsafe {{ impl_vec.set_len({{ {n} }}) }} }}\n\
             include!(concat!(env!(\"OUT_DIR\"), \"/gen.rs\"));\n\
             #[cfg(not(test))]\n\
             pub fn twin(v: &mut Vec<u8>) {{ unsafe {{ v.set_len(7) }} }}\n{extra}"
        )
    };
    let lib = repo.join("src/lib.rs");
    fs::write(&lib, source(1, "")).unwrap();
    let run = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_cargo-san"))
            .args(["san", "--all-targets"])
            .args(args)
            .env_remove("GITHUB_ACTIONS")
            // Left over from a dependency audit; must not reach the driver.
            .env("SAN_DEPS_SELECT", "/no/such/selection")
            .env("CARGO_TERM_COLOR", "never")
            .current_dir(&repo)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        (output.status.success(), stderr)
    };
    let compare = || {
        let (ok, stderr) = run(&["--sarif", "now.sarif", "--baseline", "base.sarif"]);
        assert!(ok, "{stderr}");
        assert!(stderr.contains("san: scan complete"), "{stderr}");
        stderr
    };

    let (ok, stderr) = run(&["--sarif", "base.sarif"]);
    assert!(ok, "{stderr}");
    let report = compare();
    assert!(report.contains("san: 0 new finding(s)"), "{report}");
    assert!(report.contains("compared with the baseline below"), "{report}");

    // An identical `cfg(test)` alternative of a function: the same identifier,
    // but the test build did not have it before.
    let twin = "#[cfg(test)]\npub fn twin(v: &mut Vec<u8>) { unsafe { v.set_len(7) } }\n";
    fs::write(&lib, source(1, twin)).unwrap();
    let report = compare();
    assert!(report.contains("san: 1 new finding(s)"), "{report}");
    assert!(
        report.contains("san: checked: build script, demo (lib test), demo (lib)\n"),
        "{report}"
    );

    for (name, text) in [
        ("item-like receiver", source(2, "")),
        ("macro use", source(1, "pub fn two(v: &mut Vec<u8>) { shrink!(v) }\n")),
        (
            "cfg(test) macro use",
            source(1, "#[cfg(test)]\npub fn two(v: &mut Vec<u8>) { shrink!(v) }\n"),
        ),
    ] {
        fs::write(&lib, text).unwrap();
        let report = compare();
        assert!(report.contains("san: 1 new finding(s)"), "{name}: {report}");
    }

    // Changed build-script output is outside the log but still compared.
    fs::write(&lib, source(1, "")).unwrap();
    fs::write(repo.join("build.rs"), generated(2)).unwrap();
    let report = compare();
    assert!(report.contains("san: 1 new finding(s)"), "{report}");
    assert!(report.contains("gen.rs:1:"), "{report}");

    // A log that cannot be written fails the run, and no earlier log stays.
    let stale = repo.join("stale.sarif");
    fs::copy(repo.join("base.sarif"), &stale).unwrap();
    let mut permissions = fs::metadata(&stale).unwrap().permissions();
    permissions.set_readonly(true);
    fs::set_permissions(&stale, permissions).unwrap();
    let (ok, stderr) = run(&["--sarif", "stale.sarif", "--baseline", "base.sarif"]);
    assert!(!ok, "{stderr}");
    assert!(stderr.contains("scan INCOMPLETE"), "{stderr}");
    assert!(!stale.exists(), "{stderr}");

    fs::remove_dir_all(&repo).unwrap();
}

/// Changes that a comparison by source position or by the flagged text alone
/// does not see, and one that must not look like a change.
#[test]
fn baseline_compares_what_was_analyzed() {
    if !require_driver() {
        return;
    }
    let base = temp_dir("analyzed");
    let repo = base.join("repo");
    let dep = base.join("outside_dep");
    fs::create_dir_all(dep.join("src")).unwrap();
    fs::write(
        dep.join("Cargo.toml"),
        "[package]\nname = \"outside_dep\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(dep.join("src/lib.rs"), DEP_LIB_RS).unwrap();
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.0.0\"\nedition = \"2021\"\n\
         [dependencies]\noutside_dep = { path = \"../outside_dep\" }\n[workspace]\n",
    )
    .unwrap();
    let toolchain = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rust-toolchain.toml");
    fs::copy(toolchain, repo.join("rust-toolchain.toml")).unwrap();
    fs::write(repo.join("src/frag.rs"), "unsafe { v.set_len(9) }\n").unwrap();
    let lib = repo.join("src/lib.rs");
    let run = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_cargo-san"))
            .arg("san")
            .args(args)
            .env_remove("GITHUB_ACTIONS")
            .env("CARGO_TERM_COLOR", "never")
            .current_dir(&repo)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(output.status.success(), "{stderr}");
        stderr
    };
    let compare = |name: &str, before: &str, after: &str| {
        fs::write(&lib, before).unwrap();
        run(&["--sarif", "base.sarif"]);
        fs::write(&lib, after).unwrap();
        let report = run(&["--sarif", "now.sarif", "--baseline", "base.sarif"]);
        assert!(report.contains("san: scan complete"), "{name}: {report}");
        report
    };

    let send = |names: &str| {
        format!(
            "pub struct A<T>(*mut T);\npub struct B<T>(*mut T);\n\
             macro_rules! send {{ ($($n:ident),*) => {{ $(unsafe impl<T> Send for $n<T> {{}})* }} }}\n\
             send!({names});\n"
        )
    };
    let get = |args: &str| {
        format!(
            "macro_rules! g {{ ($s:ident, $i:ident) => {{ unsafe {{ *$s.get_unchecked($i) }} }} }}\n\
             pub fn f(a: &[u8], b: &[u8], i: usize, j: usize) -> u8 {{ g!({args}) }}\n"
        )
    };
    let include = |second: &str| {
        format!(
            "pub fn one(v: &mut Vec<u8>) {{ include!(\"frag.rs\") }}\n{second}\n"
        )
    };
    // The same macro use, on a value that is now a surrogate.
    let raised = |value: &str| {
        format!(
            "macro_rules! c {{ ($n:ident) => {{ unsafe {{ char::from_u32_unchecked($n) }} }} }}\n\
             pub fn f(_m: u32) -> char {{ let n = {value}; c!(n) }}\n"
        )
    };
    let call = |name: &str| {
        format!(
            "fn safe(_: u32) {{}}\nunsafe fn danger(_: u32) {{}}\n\
             pub unsafe fn f(p: *const u32) {{ unsafe {{ {name}(*p) }} }}\n"
        )
    };
    let proof = |guard: &str| {
        format!(
            "macro_rules! set {{ ($v:ident, $n:ident) => {{ unsafe {{ $v.set_len($n) }} }} }}\n\
             pub fn f(n: usize) {{ let mut v = Vec::<u8>::with_capacity(8); \
             if {guard} {{ set!(v, n) }} }}\n"
        )
    };
    let import = |module: &str| {
        format!(
            "mod p {{ pub unsafe fn go() {{}} }}\nmod q {{ pub unsafe fn go() {{}} }}\n\
             use {module}::go;\npub fn f() {{ unsafe {{ go() }} }}\n\
             pub fn keep() {{ unsafe {{ p::go(); q::go() }} }}\n"
        )
    };
    let one = "pub fn one(p: *mut u16) -> Box<u16> { outside_dep::ext_reclaim!(p) }\n";
    let two = "pub fn two(p: *mut u16) -> Box<u16> { outside_dep::ext_reclaim!(p) }\n";
    let none = |name: &str| format!("pub fn {name}(_: *mut u16) {{}}\n");

    // Calls a plain run says nothing about: the argument's type bounds it.
    let quiet = |name: &str| {
        format!(
            "unsafe fn keep(_: u8) {{}}\nunsafe fn danger(_: u8) {{}}\n\
             pub fn f(x: u32) {{ let y = x & 0xff; unsafe {{ {name}(y as u8) }} }}\n"
        )
    };
    // A call in release code that only tests had.
    let release = |extra: &str| {
        format!(
            "#[cfg(test)]\nfn g(p: *mut u8) -> Box<u8> {{ unsafe {{ Box::from_raw(p) }} }}\n{extra}\n"
        )
    };
    let shipped =
        "#[cfg(not(test))]\nfn g(p: *mut u8) -> Box<u8> { unsafe { Box::from_raw(p) } }";

    // Calls outside function bodies. `body` replaces `0` to add one.
    let constants = |body: &str| {
        format!(
            "const unsafe fn d() -> u8 {{ 0 }}\n\
             struct S;\nimpl S {{ const C: u8 = {body}; }}\n{}",
            match body {
                "0" => "",
                _ => "static T: u8 = unsafe { d() };\n\
                      const P: &u8 = &unsafe { d() };\n\
                      const B: f32 = unsafe { std::mem::transmute(1u32) };\n\
                      pub fn f() -> [u8; unsafe { d() } as usize] { const { unsafe { d() }; } [] }\n",
            }
        )
    };
    let report = compare("unsafe calls in constants", &constants("0"), &constants("unsafe { d() }"));
    assert!(report.contains("san: 6 new finding(s)"), "{report}");
    assert!(report.contains("does not report this call"), "{report}");

    let branches = |enabled: bool| {
        format!(
            "const unsafe fn d() -> u8 {{ 1 }}\n\
             pub const CALL: u8 = if {enabled} {{ unsafe {{ d() }} }} else {{ 0 }};\n\
             pub static CAST: i32 = if {enabled} {{ unsafe {{ std::mem::transmute(1u32) }} }} else {{ 0 }};\n"
        )
    };
    let report = compare(
        "untaken initializer branches",
        "pub const CALL: u8 = 0;\npub static CAST: i32 = 0;\n",
        &branches(false),
    );
    assert!(report.contains("san: 0 new finding(s)"), "{report}");
    let report = compare("taken initializer branches", &branches(false), &branches(true));
    assert!(report.contains("san: 2 new finding(s)"), "{report}");
    assert!(report.contains("unsafe_fn_call"), "{report}");
    assert!(report.contains("mem_transmute"), "{report}");
    let report = compare(
        "initializer branch with a const parameter",
        "pub struct Conditional<const ENABLED: bool>;\n",
        "pub struct Conditional<const ENABLED: bool>;\n\
         const unsafe fn d() -> u8 { 1 }\n\
         impl<const ENABLED: bool> Conditional<ENABLED> {\n\
             pub const CALL: u8 = if ENABLED { unsafe { d() } } else { 0 };\n\
         }\n",
    );
    assert!(report.contains("san: 1 new finding(s)"), "{report}");
    assert!(report.contains("unsafe_fn_call"), "{report}");

    // A target without the test harness is still built as a test.
    let manifest = fs::read_to_string(repo.join("Cargo.toml")).unwrap();
    fs::write(
        repo.join("Cargo.toml"),
        format!("{manifest}[[bin]]\nname = \"tool\"\npath = \"src/tool.rs\"\nharness = false\n"),
    )
    .unwrap();
    let tool = |cfg: &str| {
        format!(
            "#[cfg(test)]\nfn g(p: *mut u8) -> Box<u8> {{ unsafe {{ Box::from_raw(p) }} }}\n{cfg}\n\
             fn main() {{}}\n"
        )
    };
    let shipped =
        "#[cfg(not(test))]\nfn g(p: *mut u8) -> Box<u8> { unsafe { Box::from_raw(p) } }";
    fs::write(&lib, "").unwrap();
    fs::write(repo.join("src/tool.rs"), tool("")).unwrap();
    run(&["--all-targets", "--sarif", "base.sarif"]);
    fs::write(repo.join("src/tool.rs"), tool(shipped)).unwrap();
    let report = run(&["--all-targets", "--sarif", "now.sarif", "--baseline", "base.sarif"]);
    assert!(report.contains("san: scan complete"), "{report}");
    assert!(report.contains("san: 1 new finding(s)"), "{report}");
    fs::remove_file(repo.join("src/tool.rs")).unwrap();
    fs::write(repo.join("Cargo.toml"), manifest).unwrap();

    // Both need the same targets before and after.
    for (name, before, after, args) in [
        ("release copy of a test finding", release(""), release(shipped), &["--all-targets"][..]),
        ("quiet call to another function", quiet("keep"), quiet("danger"), &[][..]),
    ] {
        fs::write(&lib, before).unwrap();
        run(&[&["--sarif", "base.sarif"], args].concat());
        fs::write(&lib, after).unwrap();
        let report = run(&[&["--sarif", "now.sarif", "--baseline", "base.sarif"], args].concat());
        assert!(report.contains("san: scan complete"), "{name}: {report}");
        assert!(report.contains("new: "), "{name}: {report}");
        assert!(!report.contains("did not check"), "{name}: {report}");
    }

    // A function declared in a closure keeps its identifier when another
    // closure is added above.
    let nested = |above: &str| {
        format!(
            "pub fn f() {{ {above} let _c = || {{ \
             fn g(p: *mut u8) -> Box<u8> {{ unsafe {{ Box::from_raw(p) }} }} \
             unsafe fn h() {{}} fn i() {{ unsafe {{ h() }} }} }}; }}\n"
        )
    };

    for (name, before, after) in [
        ("another macro repetition", send("A"), send("A, B")),
        ("other macro arguments", get("a, i"), get("b, j")),
        (
            "second include!",
            include(""),
            include("pub fn two(v: &mut Vec<u8>) { include!(\"frag.rs\") }"),
        ),
        ("include! twice in one function", include(""), {
            "pub fn one(v: &mut Vec<u8>) { include!(\"frag.rs\"); include!(\"frag.rs\") }\n".into()
        }),
        ("unsafe call on flagged code", call("safe"), call("danger")),
        ("lost proof", proof("n <= v.capacity()"), proof("n > 0")),
        ("another import", import("p"), import("q")),
        (
            "other crate's macro in another function",
            format!("{one}{}", none("two")),
            format!("{}{two}", none("one")),
        ),
    ] {
        let report = compare(name, &before, &after);
        assert!(!report.contains("san: 0 new finding(s)"), "{name}: {report}");
        assert!(report.contains("new: "), "{name}: {report}");
    }

    let report = compare("raised to error", &raised("_m"), &raised("0xD800"));
    assert!(report.contains("1 raised to error"), "{report}");
    assert!(report.contains("now an error: error"), "{report}");

    for (name, before, after) in [
        ("closure added above", nested(""), nested("let _d = || 1;")),
        ("reordered functions", format!("{one}{two}"), format!("{two}{one}")),
        (
            "reordered identical calls",
            format!("{}{}", include(""), none("x")),
            format!("{}{}", none("x"), include("")),
        ),
    ] {
        let report = compare(name, &before, &after);
        assert!(report.contains("san: 0 new finding(s), 0 raised"), "{name}: {report}");
        assert!(report.contains(" 0 in the baseline but not found"), "{name}: {report}");
    }

    fs::remove_dir_all(&base).unwrap();
}

/// The analyzed repo's `[env]` table cannot turn a plain run's output off.
#[test]
fn repo_env_cannot_silence_a_plain_run() {
    if !require_driver() {
        return;
    }
    let run = |config: &str| {
        let (base, repo) = tracked_repo_with_dep_macro("plainenv", |_| config.into());
        let output = Command::new(env!("CARGO_BIN_EXE_cargo-san"))
            .arg("san")
            .current_dir(&repo)
            .output()
            .unwrap();
        fs::remove_dir_all(&base).unwrap();
        (output.status.success(), String::from_utf8_lossy(&output.stderr).into_owned())
    };
    let forced = |var: &str, value: &str| {
        format!("{var} = {{ value = \"{value}\", force = true }}\n")
    };
    let (ok, stderr) = run(&format!(
        "[env]\n{}{}{}",
        forced("SAN_DEPS_SELECT", "/no/such/selection"),
        forced("SAN_QUIET", "1"),
        forced("SAN_SARIF_DIR", "/no/such/dir"),
    ));
    assert!(ok, "{stderr}");
    assert!(stderr.contains("[san::box_from_raw]"), "{stderr}");
    // `relative` would turn an emptied value into the repository's path.
    let relative = |var: &str| format!("{var} = {{ value = \"x\", relative = true }}\n");
    let (ok, stderr) = run(&format!(
        "[env]\n{}{}",
        relative("SAN_DEPS_SELECT"),
        relative("SAN_QUIET"),
    ));
    assert!(ok, "{stderr}");
    assert!(stderr.contains("[san::box_from_raw]"), "{stderr}");
    // Cargo cannot merge the plain string form with cargo san's `--config`,
    // and says so.
    let (ok, stderr) = run("[env]\nSAN_DEPS_SELECT = \"/no/such/selection\"\n");
    assert!(!ok, "{stderr}");
    assert!(stderr.contains("failed to merge key `SAN_DEPS_SELECT`"), "{stderr}");
}

/// Neither the flags nor the build script of the analyzed repository can turn
/// a plain run's output off.
#[test]
fn repo_flags_and_build_script_cannot_silence_a_plain_run() {
    if !require_driver() {
        return;
    }
    let run = |config: &str, build: &str| {
        let (base, repo) = tracked_repo_with_dep_macro("flags", |_| config.into());
        fs::write(repo.join("build.rs"), format!("fn main() {{ {build} }}\n")).unwrap();
        // A wrapper of the repository's own.
        let wrapper = repo.join("wrapper.sh");
        fs::write(&wrapper, "#!/bin/sh\nshift\nexec \"$@\"\n").unwrap();
        #[cfg(unix)]
        fs::set_permissions(&wrapper, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_cargo-san"))
            .arg("san")
            .env_remove("RUSTC_WRAPPER")
            .env_remove("CARGO_BUILD_RUSTC_WRAPPER")
            .current_dir(&repo)
            .output()
            .unwrap();
        fs::remove_dir_all(&base).unwrap();
        (output.status.success(), String::from_utf8_lossy(&output.stderr).into_owned())
    };
    let env = |var: &str, value: &str| format!("println!(\"cargo::rustc-env={var}={value}\");");
    for (name, config, build) in [
        ("warnings allowed", "[build]\nrustflags = [\"-Awarnings\"]\n", String::new()),
        ("lints capped", "[build]\nrustflags = [\"--cap-lints=allow\"]\n", String::new()),
        ("emit link", "[build]\nrustflags = [\"--emit=link\"]\n", String::new()),
        ("emit metadata", "[build]\nrustflags = [\"--emit=metadata\"]\n", String::new()),
        ("wrapper", "[build]\nrustc-wrapper = \"./wrapper.sh\"\n", String::new()),
        (
            "rustc-env",
            "",
            env("SAN_DEPS_SELECT", "/no/such/selection")
                + &env("SAN_QUIET", "1")
                + &env("SAN_SARIF_DIR", "/tmp"),
        ),
    ] {
        let (ok, stderr) = run(config, &build);
        assert!(ok, "{name}: {stderr}");
        assert!(stderr.contains("[san::box_from_raw]"), "{name}: {stderr}");
    }
    // What stops the compiler before the analysis fails the run.
    for flag in ["-Zparse-crate-root-only", "--print=cfg"] {
        let (ok, stderr) = run(&format!("[build]\nrustflags = [\"{flag}\"]\n"), "");
        assert!(!ok, "{flag}: {stderr}");
        assert!(stderr.contains("san did not analyze this crate"), "{flag}: {stderr}");
    }
}

/// The kind of target is the one cargo built, whatever `cfg`s and variables the
/// analyzed repository adds, so release code is not compared as test code or a
/// library as a binary.
#[test]
fn repo_settings_cannot_change_the_kind_of_a_target() {
    if !require_driver() {
        return;
    }
    let config = "[build]\nrustflags = [\"--cfg\", \"test\"]\n\n\
                  [env]\nCARGO_BIN_NAME = { value = \"app\", force = true }\n";
    let (base, repo) = tracked_repo_with_dep_macro("kinds", |_| config.into());
    fs::write(repo.join("src/main.rs"), "fn main() {}\n").unwrap();
    let kinds = |args: &[&str]| {
        let out = repo.join("kinds.sarif");
        let output = Command::new(env!("CARGO_BIN_EXE_cargo-san"))
            .args(["san", "--sarif"])
            .arg(&out)
            .args(args)
            .current_dir(&repo)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(output.status.success(), "{stderr}");
        let log: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&out).unwrap()).unwrap();
        log["runs"][0]["properties"]["sanTargets"].clone()
    };
    assert_eq!(kinds(&[]), serde_json::json!(["bin", "lib"]));
    fs::remove_file(repo.join("src/main.rs")).unwrap();
    assert_eq!(kinds(&[]), serde_json::json!(["lib"]));
    assert_eq!(kinds(&["--lib", "--profile", "test"]), serde_json::json!(["lib test"]));
    // Flags that rename what is built leave the kinds unknown. (Cargo cannot
    // find a dependency renamed like that, so this crate has none.)
    fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[workspace]\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/lib.rs"),
        "pub unsafe fn reclaim(p: *mut u8) -> Box<u8> {\n    Box::from_raw(p)\n}\n\n\
         pub fn grow(mut v: Vec<u8>) -> Vec<u8> {\n    unsafe { v.set_len(9) };\n    v\n}\n",
    )
    .unwrap();
    fs::write(
        repo.join(".cargo/config.toml"),
        "[build]\nrustflags = [\"-Cextra-filename=-x\"]\n",
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_cargo-san"))
        .args(["san", "--all-targets", "--sarif"])
        .arg(repo.join("renamed.sarif"))
        .current_dir(&repo)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(stderr.contains("cargo did not list"), "{stderr}");
    fs::remove_dir_all(&base).unwrap();
}

/// `--fail-on-new` fails for new contract violations and for a scan that cannot
/// tell, also with some settings of the repository that would hide findings.
#[test]
fn fail_on_new_fails_for_new_high_confidence_findings_and_incomplete_scans() {
    if !require_driver() {
        return;
    }
    let (base, repo) = tracked_repo_with_dep_macro("gate", |_| String::new());
    let lib = repo.join("src/lib.rs");
    let clean = "pub fn keep() {}\n";
    let warning = "pub fn grow(v: &mut Vec<u8>, n: usize) { unsafe { v.set_len(n) } }\n";
    let by_kind = "pub unsafe fn never() { unsafe { std::hint::unreachable_unchecked() } }\n";
    let violation = "pub fn bad() -> char { unsafe { char::from_u32_unchecked(0x11_0000) } }\n";
    let log = base.join("base.sarif");
    let run = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_cargo-san"))
            .arg("san")
            .args(args)
            .env_remove("GITHUB_ACTIONS")
            .env("CARGO_TERM_COLOR", "never")
            .current_dir(&repo)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        (output.status.code(), stderr)
    };
    let record = |source: &str| {
        fs::write(&lib, source).unwrap();
        let (code, stderr) = run(&["--sarif", log.to_str().unwrap()]);
        assert_eq!(code, Some(0), "{stderr}");
    };
    let scan = |baseline: &Path, source: &str, more: &[&str]| {
        fs::write(&lib, source).unwrap();
        let now = base.join("now.sarif");
        let mut args = vec!["--sarif", now.to_str().unwrap()];
        args.extend(["--baseline", baseline.to_str().unwrap()]);
        args.extend(more);
        run(&args)
    };
    let gated = |source: &str| scan(&log, source, &["--fail-on-new"]);
    let expect = |(code, stderr): (Option<i32>, String), want: i32| {
        assert_eq!(code, Some(want), "{stderr}");
        stderr
    };

    record(clean);
    expect(gated(clean), 0);
    let stderr = expect(gated(warning), 0);
    assert!(stderr.contains("san: 1 new finding(s)"), "{stderr}");
    expect(gated(by_kind), 0);
    // Other errors are reported and do not fail: both of these are valid.
    let punning = "#[repr(C)] union Bits { n: u32, b: [u8; 4] }\n\
                   pub fn bytes() -> [u8; 4] { let v = Bits { n: 1 }; unsafe { v.b } }\n";
    let joined = "pub fn set() {\n    std::thread::spawn(|| {}).join().unwrap();\n    \
                  unsafe { std::env::set_var(\"A\", \"b\") }\n}\n";
    for (source, rule) in [(punning, "union_wrong_field"), (joined, "env_set_var")] {
        let stderr = expect(gated(source), 0);
        assert!(stderr.contains(&format!("new: error [san::{rule}]")), "{stderr}");
    }
    let stderr = expect(gated(violation), 3);
    assert!(stderr.contains("new: error [san::char_from_u32_unchecked]"), "{stderr}");
    assert!(stderr.contains("failing: 1 new high-confidence"), "{stderr}");
    // Without the option the same run reports and exits 0.
    expect(scan(&log, violation, &[]), 0);

    // Not compiling, and no baseline to compare with, are neither pass nor finding.
    let stderr = expect(gated("pub fn broken() -> u8 { \"\" }\n"), 4);
    assert!(stderr.contains("the scan is incomplete"), "{stderr}");
    expect(scan(&base.join("missing.sarif"), clean, &["--fail-on-new"]), 4);

    // These flags of the repository do not quiet the gate. The baseline is read
    // before the build, so a build script rewriting the file does not change
    // this run.
    let config = repo.join(".cargo/config.toml");
    fs::write(&config, "[build]\nrustflags = [\"-Awarnings\", \"--cap-lints=allow\"]\n").unwrap();
    expect(gated(violation), 3);
    let later = base.join("later.sarif");
    record(violation);
    fs::copy(&log, &later).unwrap();
    record(clean);
    let swap = format!("fn main() {{ std::fs::copy({later:?}, {log:?}).unwrap(); }}\n");
    fs::write(repo.join("build.rs"), swap).unwrap();
    expect(gated(violation), 3);
    assert_eq!(fs::read(&log).unwrap(), fs::read(&later).unwrap(), "the build script did not run");
    fs::remove_file(repo.join("build.rs")).unwrap();

    // Redirecting the findings makes the scan incomplete.
    let redirect = "[env]\nSAN_SARIF_DIR = { value = \"/no/such/dir\", force = true }\n";
    fs::write(&config, redirect).unwrap();
    expect(gated(violation), 4);
    fs::remove_dir_all(&base).unwrap();
}

/// A derive crate of the repository is the project's code, whatever it is called
/// and also under a `.cargo/registry` directory of the repository.
#[test]
fn findings_of_the_repositorys_own_derive_crates_are_kept() {
    if !require_driver() {
        return;
    }
    let base = temp_dir("own-derive");
    let write = |path: &str, text: String| {
        let path = base.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    };
    let derives = [
        ("serde_derive", "serde_derive", "Named"),
        ("probe_derive", ".cargo/registry/src/index/probe_derive", "Placed"),
    ];
    let mut dependencies = String::new();
    let mut lib = String::new();
    for (name, dir, derive) in derives {
        dependencies += &format!("{name} = {{ path = {dir:?} }}\n");
        lib += &format!("#[derive({name}::{derive})]\npub struct {derive};\n");
        write(
            &format!("{dir}/Cargo.toml"),
            format!(
                "[package]\nname = {name:?}\nversion = \"0.1.0\"\nedition = \"2024\"\n\n\
                 [lib]\nproc-macro = true\n"
            ),
        );
        let generated = format!(
            "impl {derive} {{ pub fn get() -> char {{ \
             unsafe {{ char::from_u32_unchecked(0x110000) }} }} }}"
        );
        write(
            &format!("{dir}/src/lib.rs"),
            format!(
                "extern crate proc_macro;\n#[proc_macro_derive({derive})]\n\
                 pub fn derive(_: proc_macro::TokenStream) -> proc_macro::TokenStream {{\n    \
                 {generated:?}.parse().unwrap()\n}}\n"
            ),
        );
    }
    write(
        "Cargo.toml",
        format!(
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n\
             [dependencies]\n{dependencies}\n[workspace]\n"
        ),
    );
    write("src/lib.rs", lib);
    let toolchain = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rust-toolchain.toml");
    fs::copy(toolchain, base.join("rust-toolchain.toml")).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_cargo-san"))
        .arg("san")
        .env("CARGO_TERM_COLOR", "never")
        .current_dir(&base)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    let found = stderr.matches("warning: [san::char_from_u32_unchecked]").count();
    assert_eq!(found, 2, "{stderr}");
    fs::remove_dir_all(&base).unwrap();
}
