use super::*;
use serde_json::Value;
use std::collections::HashSet;

fn rec(path: &Path, line: u32, rule: &str, level: Level, msg: &str) -> Record {
    Record {
        path: path.to_path_buf(),
        start_line: line,
        start_column: 5,
        end_line: line,
        end_column: 17,
        rule_id: rule.to_string(),
        level,
        message: msg.to_string(),
        id: String::new(),
        detail: String::new(),
        hidden: false,
        silent: false,
    }
}

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "san-sarif-test-{tag}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    canonical(&dir)
}

fn lib(records: Vec<Record>) -> Target {
    Target { kind: "lib".into(), unit: String::new(), records }
}

fn parse(records: &[Record], root: &Path) -> Value {
    let (text, summary) = render_sarif(&[lib(records.to_vec())], &SourceScope::new(root), &RunInfo::default());
    assert_eq!(summary.written + summary.omitted, records.len());
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("invalid JSON ({e}):\n{text}"))
}

#[test]
fn record_line_round_trip() {
    let r = Record {
        path: PathBuf::from("/tmp/dir with\ttab/src/lib.rs"),
        start_line: 3,
        start_column: 1,
        end_line: 4,
        end_column: 9,
        rule_id: "box_from_raw".into(),
        level: Level::Error,
        message: "multi\nline \\ message\twith tab and ünïcödé \"quotes\"".into(),
        id: "san1-00".into(),
        detail: "one\ntwo".into(),
        hidden: true,
        silent: false,
    };
    let line = r.to_line();
    assert!(!line.contains('\n'));
    assert_eq!(line.split('\t').count(), 11);
    assert_eq!(Record::from_line(&line), Some(r));
}

#[test]
fn malformed_record_lines_are_rejected() {
    for bad in [
        "",
        "rule\twarning\t/p\t1\t1\t1",
        "rule\tbogus\t/p\t1\t1\t1\t2\tmsg\t\t\t",
        "rule\twarning\t/p\tx\t1\t1\t2\tmsg\t\t\t",
        "rule\twarning\t/p\t1\t1\t1\t2\tmsg\ti\td\tu\textra",
        "\twarning\t/p\t1\t1\t1\t2\tmsg\t\t\t",
        "rule\twarning\t/p\t1\t1\t1\t2\tbad escape \\q\t\t\t",
    ] {
        assert_eq!(Record::from_line(bad), None, "{bad:?}");
    }
}

#[test]
fn collect_merges_sorts_and_dedups() {
    let dir = temp_dir("collect");
    let a = rec(
        Path::new("/r/src/b.rs"),
        10,
        "ptr_read",
        Level::Warning,
        "m",
    );
    let b = rec(
        Path::new("/r/src/a.rs"),
        2,
        "box_from_raw",
        Level::Error,
        "m",
    );
    write_records(&dir, "crate_one", "lib", "u", &[a.clone(), b.clone()]).unwrap();
    // Same finding again from a second target of the same crate.
    write_records(&dir, "crate one/test", "lib", "u", &[a.clone()]).unwrap();
    fs::write(
        dir.join("unrelated.txt"),
        "box_from_raw\terror\t/x\t1\t1\t1\t2\tm\n",
    )
    .unwrap();

    let targets = collect_records(&dir).unwrap();
    assert_eq!(targets.len(), 2);
    assert_eq!(group(&targets), vec![(b, 1), (a, 1)]);
    assert!(collect_records(&dir.join("missing")).unwrap().is_empty());
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn sarif_log_shape() {
    let root = temp_dir("shape");
    let records = vec![
        rec(
            &root.join("src/main.rs"),
            7,
            "box_from_raw",
            Level::Error,
            "`Box::from_raw` on a pointer \"p\"",
        ),
        rec(
            &root.join("crates/x/src/lib.rs"),
            1,
            "mem_forget",
            Level::Note,
            "leak",
        ),
        rec(
            &root.join("src/main.rs"),
            9,
            "ptr_read",
            Level::Warning,
            "read",
        ),
    ];
    let v = parse(&records, &root);

    assert_eq!(v["version"], "2.1.0");
    assert_eq!(v["$schema"], SCHEMA_URI);
    let runs = v["runs"].as_array().unwrap();
    assert_eq!(
        runs.len(),
        1,
        "GitHub requires a single run per tool/category"
    );
    let run = &runs[0];

    let driver = &run["tool"]["driver"];
    assert_eq!(driver["name"], "san");
    assert_eq!(driver["semanticVersion"], env!("CARGO_PKG_VERSION"));
    let rules = driver["rules"].as_array().unwrap();
    assert_eq!(rules.len(), rules::RULES.len());
    let mut ids = HashSet::new();
    for rule in rules {
        let id = rule["id"].as_str().unwrap();
        assert!(ids.insert(id), "duplicate rule {id}");
        assert!(
            !rule["shortDescription"]["text"]
                .as_str()
                .unwrap()
                .is_empty()
        );
        assert!(!rule["fullDescription"]["text"].as_str().unwrap().is_empty());
        let uri = rule["helpUri"].as_str().unwrap();
        assert!(uri.starts_with("https://") && !uri.contains("/../"), "{uri}");
        let level = rule["defaultConfiguration"]["level"].as_str().unwrap();
        assert!(["error", "warning", "note"].contains(&level));
    }

    // No absolute local paths anywhere in the log.
    assert!(run.get("originalUriBaseIds").is_none());
    assert!(
        !render_sarif(&[lib(records.to_vec())], &SourceScope::new(&root), &RunInfo::default())
            .0
            .contains(root.to_str().unwrap())
    );
    assert_eq!(run["columnKind"], "unicodeCodePoints");

    let results = run["results"].as_array().unwrap();
    assert_eq!(results.len(), 3);
    let levels: Vec<_> = results
        .iter()
        .map(|r| r["level"].as_str().unwrap())
        .collect();
    // Results are sorted by path, whatever order the records come in.
    assert_eq!(levels, ["note", "error", "warning"]);
    let mut sorted = records.clone();
    sorted.sort();
    for (res, r) in results.iter().zip(&sorted) {
        let idx = res["ruleIndex"].as_u64().unwrap() as usize;
        assert_eq!(rules[idx]["id"], res["ruleId"]);
        assert_eq!(res["ruleId"], r.rule_id.as_str());
        assert_eq!(res["message"]["text"], r.message.as_str());
        let loc = &res["locations"][0]["physicalLocation"];
        assert_eq!(loc["artifactLocation"]["uriBaseId"], SRCROOT);
        let region = &loc["region"];
        assert_eq!(region["startLine"], r.start_line);
        assert_eq!(region["startColumn"], 5);
        assert_eq!(region["endLine"], r.end_line);
        assert_eq!(region["endColumn"], 17);
    }
    let uris: Vec<_> = results
        .iter()
        .map(|r| {
            r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                .as_str()
                .unwrap()
        })
        .collect();
    assert_eq!(uris, ["crates/x/src/lib.rs", "src/main.rs", "src/main.rs"]);
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn paths_outside_root_are_omitted() {
    let root = temp_dir("root");
    let other = temp_dir("other");
    let records = [
        rec(&other.join("lib.rs"), 1, "ptr_read", Level::Warning, "m"),
        rec(&root.join("src/lib.rs"), 2, "ptr_read", Level::Warning, "m"),
    ];
    let (text, summary) = render_sarif(&[lib(records.to_vec())], &SourceScope::new(&root), &RunInfo::default());
    assert_eq!(
        summary,
        Summary {
            written: 1,
            omitted: 1
        }
    );
    assert!(
        !text.contains(other.to_str().unwrap()),
        "outside path leaked"
    );
    let v: Value = serde_json::from_str(&text).unwrap();
    let results = v["runs"][0]["results"].as_array().unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(
        results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "src/lib.rs"
    );
    fs::remove_dir_all(&root).unwrap();
    fs::remove_dir_all(&other).unwrap();
}

#[test]
fn symlinked_paths_are_relativized() {
    // Paths reported through a symlink still map under the (canonical) root.
    let root = temp_dir("symroot");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(root.join("src/lib.rs"), "").unwrap();
    let link = std::env::temp_dir().join(format!("san-sarif-link-{}", std::process::id()));
    let _ = fs::remove_file(&link);
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&root, &link).unwrap();
        let v = parse(
            &[rec(
                &link.join("src/lib.rs"),
                1,
                "ptr_read",
                Level::Warning,
                "m",
            )],
            &link,
        );
        let loc =
            &v["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"];
        assert_eq!(loc["uri"], "src/lib.rs");
        assert_eq!(loc["uriBaseId"], SRCROOT);
        fs::remove_file(&link).unwrap();
    }
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn uris_are_percent_encoded() {
    let root = temp_dir("enc");
    let v = parse(
        &[rec(
            &root.join("my dir/a#b%.rs"),
            1,
            "ptr_read",
            Level::Warning,
            "m",
        )],
        &root,
    );
    let loc = &v["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"];
    assert_eq!(loc["uri"], "my%20dir/a%23b%25.rs");
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn unknown_rule_gets_a_descriptor() {
    let root = temp_dir("unknown");
    let v = parse(
        &[rec(
            &root.join("a.rs"),
            1,
            "brand_new_rule",
            Level::Warning,
            "m",
        )],
        &root,
    );
    let rules = v["runs"][0]["tool"]["driver"]["rules"].as_array().unwrap();
    assert_eq!(rules.len(), rules::RULES.len() + 1);
    let idx = v["runs"][0]["results"][0]["ruleIndex"].as_u64().unwrap() as usize;
    assert_eq!(rules[idx]["id"], "brand_new_rule");
    assert_eq!(rules[idx]["name"], "BrandNewRule");
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn empty_log_still_has_results_array() {
    let root = temp_dir("empty");
    let v = parse(&[], &root);
    assert_eq!(v["runs"][0]["results"], Value::Array(vec![]));
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn degenerate_regions_are_clamped() {
    let root = temp_dir("clamp");
    let mut r = rec(&root.join("a.rs"), 0, "ptr_read", Level::Warning, "m");
    r.start_column = 0;
    r.end_line = 0;
    r.end_column = 0;
    let v = parse(&[r], &root);
    let region = &v["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"];
    assert_eq!(region["startLine"], 1);
    assert_eq!(region["startColumn"], 1);
    assert_eq!(region["endLine"], 1);
    assert_eq!(region["endColumn"], 1);
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn json_strings_escape_control_characters() {
    assert_eq!(json_str("a\u{1}b\"c\\d\n"), r#""a\u0001b\"c\\d\n""#);
}

#[test]
fn rule_names_are_pascal_case() {
    assert_eq!(pascal_case("use_after_free"), "UseAfterFree");
    assert_eq!(pascal_case("ptr_read"), "PtrRead");
}

// ---------------------------------------------------------------------------
// Catalog ↔ checker sources
// ---------------------------------------------------------------------------

/// Every `rule_id: "..."` literal in the analysis crate.
fn emitted_rule_ids() -> HashSet<String> {
    fn walk(dir: &Path, out: &mut HashSet<String>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let src = fs::read_to_string(&path).unwrap();
                let mut rest = src.as_str();
                while let Some(i) = rest.find("rule_id:") {
                    rest = rest[i + "rule_id:".len()..].trim_start();
                    if let Some(lit) = rest.strip_prefix('"') {
                        let end = lit.find('"').unwrap();
                        out.insert(lit[..end].to_string());
                    }
                }
            }
        }
    }
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../san/src");
    let mut out = HashSet::new();
    walk(&src, &mut out);
    // Rules of the safety contracts: `rule = "..."` lines.
    let contracts = Path::new(env!("CARGO_MANIFEST_DIR")).join("../san/contracts");
    for entry in fs::read_dir(contracts).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|e| e == "toml") {
            for line in fs::read_to_string(&path).unwrap().lines() {
                if let Some(v) = line.trim().strip_prefix("rule = \"") {
                    out.insert(v.trim_end_matches('"').to_string());
                }
            }
        }
    }
    out
}

#[test]
fn catalog_covers_every_emitted_rule() {
    let emitted = emitted_rule_ids();
    assert!(
        emitted.len() > 100,
        "scan found only {} rule ids",
        emitted.len()
    );
    let mut missing: Vec<_> = emitted
        .iter()
        .filter(|id| rules::find(id).is_none())
        .collect();
    missing.sort();
    assert!(
        missing.is_empty(),
        "add these rule ids to crates/san-sarif/src/rules.rs: {missing:?}"
    );
    let mut stale: Vec<_> = rules::RULES
        .iter()
        .map(|r| r.id)
        .filter(|id| !emitted.contains(*id))
        .collect();
    stale.sort();
    assert!(
        stale.is_empty(),
        "rules no checker emits any more: {stale:?}"
    );
}

#[test]
fn catalog_is_sorted_unique_and_points_at_real_sources() {
    let ids: Vec<_> = rules::RULES.iter().map(|r| r.id).collect();
    let mut sorted = ids.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(ids, sorted, "RULES must be sorted by id without duplicates");
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../san/src");
    for r in rules::RULES {
        assert!(
            src.join(r.source).is_file(),
            "{}: missing source {}",
            r.id,
            r.source
        );
        assert!(
            r.short.ends_with('.'),
            "{}: short description should be a sentence",
            r.id
        );
        assert!(r.id.len() <= 255);
    }
}

#[test]
fn write_records_requires_existing_dir() {
    let dir = temp_dir("nodir");
    let missing = dir.join("not-created");
    assert!(write_records(&missing, "c", "lib", "u", &[]).is_err());
    assert!(!missing.exists());
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn target_dir_files_are_omitted() {
    // A build script's OUT_DIR file pulled in with `include!` lives under the
    // repo root but in cargo's (gitignored) target directory.
    let root = temp_dir("target");
    let gen_rs = root.join("app/target/debug/build/app-0123abcd/out/gen.rs");
    fs::create_dir_all(gen_rs.parent().unwrap()).unwrap();
    fs::write(&gen_rs, "").unwrap();
    let records = [
        rec(&gen_rs, 1, "ptr_read", Level::Warning, "m"),
        rec(
            &root.join("app/src/lib.rs"),
            2,
            "ptr_read",
            Level::Warning,
            "m",
        ),
    ];
    let scope = SourceScope::new(&root).exclude(&root.join("app/target"));
    let (text, summary) = render_sarif(&[lib(records.to_vec())], &scope, &RunInfo::default());
    assert_eq!(
        summary,
        Summary {
            written: 1,
            omitted: 1
        }
    );
    assert!(!text.contains("target/"), "target dir file kept:\n{text}");
    // Without the exclusion it would have been kept.
    assert_eq!(
        SourceScope::new(&root).relative(&gen_rs).as_deref(),
        Some("app/target/debug/build/app-0123abcd/out/gen.rs")
    );
    fs::remove_dir_all(&root).unwrap();
}

#[cfg(unix)]
#[test]
fn symlink_inside_root_pointing_outside_is_outside() {
    let root = temp_dir("linkroot");
    let other = temp_dir("linkother");
    fs::write(other.join("real.rs"), "").unwrap();
    std::os::unix::fs::symlink(other.join("real.rs"), root.join("link.rs")).unwrap();
    let scope = SourceScope::new(&root);
    assert_eq!(scope.relative(&root.join("link.rs")), None);
    fs::remove_dir_all(&root).unwrap();
    fs::remove_dir_all(&other).unwrap();
}

#[test]
fn scope_env_round_trip() {
    let root = temp_dir("envscope");
    let scope = SourceScope::new(&root).exclude(&root.join("target"));
    let value = scope.excluded_env_value().unwrap();
    let dirs: Vec<_> = std::env::split_paths(&value).collect();
    assert_eq!(dirs, vec![root.join("target")]);
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn exclusions_containing_the_root_are_ignored() {
    let root = temp_dir("exroot");
    let file = root.join("src/lib.rs");
    for ex in [
        root.clone(),
        root.parent().unwrap().to_path_buf(),
        PathBuf::from("/"),
    ] {
        let scope = SourceScope::new(&root).exclude(&ex);
        assert_eq!(
            scope.relative(&file).as_deref(),
            Some("src/lib.rs"),
            "{ex:?}"
        );
    }
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn tracked_files_are_never_excluded() {
    // e.g. `.cargo/config.toml` with `build.target-dir = "src"`.
    let root = temp_dir("tracked");
    let scope = SourceScope::new(&root)
        .exclude(&root.join("src"))
        .keep_tracked(["src/lib.rs".to_string()]);
    assert_eq!(
        scope.relative(&root.join("src/lib.rs")).as_deref(),
        Some("src/lib.rs")
    );
    assert_eq!(
        scope.relative(&root.join("src/debug/build/x/out/gen.rs")),
        None
    );
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn invocation_reports_success_and_left_out_findings() {
    let root = temp_dir("invocation");
    let other = temp_dir("invocation-other");
    let records = [
        rec(&other.join("x.rs"), 1, "ptr_read", Level::Warning, "m"),
        rec(&root.join("src/lib.rs"), 2, "ptr_read", Level::Warning, "m"),
    ];
    let (text, _) = render_sarif(&[lib(records.to_vec())], &SourceScope::new(&root), &RunInfo::default());
    let v: Value = serde_json::from_str(&text).unwrap();
    let inv = &v["runs"][0]["invocations"][0];
    assert_eq!(inv["executionSuccessful"], true);
    let notes = inv["toolExecutionNotifications"].as_array().unwrap();
    assert_eq!(notes.len(), 1);
    assert_eq!(notes[0]["level"], "warning");
    assert!(
        notes[0]["message"]["text"]
            .as_str()
            .unwrap()
            .starts_with("1 finding(s) were left out")
    );

    // Nothing left out and nothing to report: no notifications array.
    let (text, _) = render_sarif(&[lib(records[1..].to_vec())], &SourceScope::new(&root), &RunInfo::default());
    let v: Value = serde_json::from_str(&text).unwrap();
    assert!(
        v["runs"][0]["invocations"][0]
            .get("toolExecutionNotifications")
            .is_none()
    );

    // An incomplete run is marked as such.
    let info = RunInfo {
        execution_successful: false,
        notifications: vec![(Level::Error, "crate `x` was not analyzed".into())],
    };
    let (text, _) = render_sarif(&[], &SourceScope::new(&root), &info);
    let v: Value = serde_json::from_str(&text).unwrap();
    let inv = &v["runs"][0]["invocations"][0];
    assert_eq!(inv["executionSuccessful"], false);
    assert_eq!(inv["toolExecutionNotifications"][0]["level"], "error");
    fs::remove_dir_all(&root).unwrap();
    fs::remove_dir_all(&other).unwrap();
}

#[test]
fn record_files_are_listed_with_their_env_stamp() {
    let dir = temp_dir("listing");
    write_records(
        &dir,
        "my_app",
        "lib",
        "u",
        &[rec(
            Path::new("/r/a.rs"),
            1,
            "ptr_read",
            Level::Warning,
            "m",
        )],
    )
    .unwrap();
    write_records(&dir, "my_app", "lib", "u", &[]).unwrap();
    write_records(&dir, "odd-name", "lib", "u", &[]).unwrap();
    fs::write(dir.join("unrelated.txt"), "").unwrap();
    fs::write(
        dir.join(format!("forged-1-0.{RECORD_FILE_EXT}")),
        "no header\n",
    )
    .unwrap();
    let files = list_record_files(&dir).unwrap();
    let stems: Vec<_> = files.iter().map(|f| f.stem.as_str()).collect();
    assert_eq!(stems, ["forged", "my_app", "my_app", "odd-name"]);
    // This test process has no SAN_SARIF_* set: an all-empty stamp.
    let empty = EnvStamp::new(None, None, None);
    assert_eq!(files[0].env, None);
    assert!(files[1..].iter().all(|f| f.env.as_ref() == Some(&empty)));
    // The header line is not mistaken for a finding.
    assert_eq!(group(&collect_records(&dir).unwrap()).len(), 1);
    assert_eq!(record_stem("a.b"), "a_b");
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn env_stamp_round_trip() {
    use std::ffi::OsStr;
    let stamp = EnvStamp::new(
        Some(OsStr::new("/tmp/d\tx")),
        Some(OsStr::new("/repo")),
        None,
    );
    assert_eq!(EnvStamp::from_line(&stamp.to_line()), Some(stamp));
    assert_eq!(EnvStamp::from_line("#san-env\ta\tb"), None);
    assert_eq!(EnvStamp::from_line("box_from_raw\twarning"), None);
}

#[test]
fn records_are_grouped_by_stem() {
    let dir = temp_dir("by-stem");
    let a = rec(&dir.join("a.rs"), 1, "box_from_raw", Level::Error, "m");
    let b = rec(&dir.join("b.rs"), 2, "ptr_read", Level::Warning, "m");
    // Same package compiled twice (e.g. for host and target), plus a
    // crate name with dashes in its stem.
    write_records(&dir, "d0_serde", "lib", "u", &[a.clone()]).unwrap();
    write_records(&dir, "d0_serde", "lib", "u", &[a.clone(), b.clone()]).unwrap();
    write_records(&dir, "d1-odd-name", "lib", "u", &[]).unwrap();
    fs::write(dir.join("selection"), "not a record file\n").unwrap();
    let groups = collect_records_by_stem(&dir).unwrap();
    assert_eq!(groups.len(), 2);
    assert_eq!(group(&groups["d0_serde"]), vec![(a, 1), (b, 1)]);
    assert!(group(&groups["d1-odd-name"]).is_empty());
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn contract_rules_link_to_the_contract_file() {
    let rule = rules::find("vec_set_len").unwrap();
    assert_eq!(
        rule_help_uri(rule),
        "https://github.com/ericsssan/san/blob/main/crates/san/contracts/std.toml"
    );
    let rule = rules::find("box_from_raw").unwrap();
    assert!(rule_help_uri(rule).ends_with("/crates/san/src/checkers/box_from_raw.rs"));
}

/// Copies are one result, and `sanCounts` has each identifier's most in any
/// target, left-out findings included.
#[test]
fn copies_are_one_counted_result() {
    let root = temp_dir("counts");
    let mut a = rec(&root.join("src/lib.rs"), 2, "ptr_read", Level::Warning, "m");
    a.id = "san1-a".into();
    let mut out = rec(Path::new("/no/such.rs"), 1, "ptr_read", Level::Error, "m");
    out.id = "san1-b".into();
    let targets = [lib(vec![a.clone(), a.clone(), out]), lib(vec![a])];
    let (text, summary) = render_sarif(&targets, &SourceScope::new(&root), &RunInfo::default());
    assert_eq!(summary, Summary { written: 1, omitted: 1 });
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["runs"][0]["results"][0]["occurrenceCount"], 2);
    let n = |count, errors| {
        serde_json::json!({ "lib": { "count": count, "errors": errors, "silent": 0, "reported": count } })
    };
    assert_eq!(v["runs"][0]["properties"]["sanTargets"], serde_json::json!(["lib"]));
    assert_eq!(
        v["runs"][0]["properties"]["sanCounts"],
        serde_json::json!([
            { "id": "san1-a", "targets": n(2, 0) },
            { "id": "san1-b", "targets": n(1, 1) },
        ])
    );
    fs::remove_dir_all(&root).unwrap();
}

/// A printed finding stands for one hidden finding about its code, not for one
/// per identifier.
#[test]
fn a_printed_finding_stands_for_one_hidden_one() {
    let call = |id: &str, hidden| {
        let mut r = rec(Path::new("/r/a.rs"), 1, "r", Level::Warning, "m");
        (r.id, r.hidden) = (id.into(), hidden);
        r
    };
    let target = lib(vec![call("p", false), call("a", true), call("b", true)]);
    let tallies = tally(&[target]);
    let reported: usize = tallies.values().map(|kinds| kinds["lib"].reported).sum();
    assert_eq!(reported, 2);
}
