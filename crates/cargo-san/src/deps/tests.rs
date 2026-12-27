use super::*;

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|a| a.to_string()).collect()
}

const CRATES_IO_SRC: &str = "registry+https://github.com/rust-lang/crates.io-index";

/// A small graph:
///
/// app (member) ── a ── f
///   ├─ pm (proc macro) ── c
///   ├─ [build] b
///   └─ [dev] d ── f, e
/// a ─ [dev] x   (a dependency's dev-dependency: never built)
/// tool (member) ── a
fn graph_json() -> String {
    let pkg = |name: &str, source: Option<&str>, proc_macro: bool| {
        let kind = if proc_macro { "proc-macro" } else { "lib" };
        json!({
            "id": format!("{name}-id"),
            "name": name,
            "version": "1.0.0",
            "source": source,
            "manifest_path": format!("/reg/{name}/Cargo.toml"),
            "targets": [{ "kind": [kind], "name": name }],
            // Package metadata may contain look-alike keys.
            "metadata": { "workspace_members": ["evil"] },
        })
    };
    let dep = |pkg: &str, kinds: &[Option<&str>]| {
        json!({
            "name": pkg,
            "pkg": format!("{pkg}-id"),
            "dep_kinds": kinds.iter().map(|k| json!({ "kind": k, "target": null })).collect::<Vec<_>>(),
        })
    };
    let node = |id: &str, deps: Vec<Value>| json!({ "id": format!("{id}-id"), "deps": deps });
    json!({
        "packages": [
            pkg("app", None, false),
            pkg("tool", None, false),
            pkg("a", Some(CRATES_IO_SRC), false),
            pkg("pm", Some(CRATES_IO_SRC), true),
            pkg("b", Some(CRATES_IO_SRC), false),
            pkg("c", Some(CRATES_IO_SRC), false),
            pkg("d", Some(CRATES_IO_SRC), false),
            pkg("e", Some(CRATES_IO_SRC), false),
            pkg("f", Some(CRATES_IO_SRC), false),
            pkg("x", Some(CRATES_IO_SRC), false),
        ],
        "workspace_members": ["app-id", "tool-id"],
        "resolve": { "nodes": [
            node("app", vec![
                dep("a", &[None]),
                dep("pm", &[None]),
                dep("b", &[Some("build")]),
                dep("d", &[Some("dev")]),
            ]),
            node("tool", vec![dep("a", &[None])]),
            node("a", vec![dep("f", &[None]), dep("x", &[Some("dev")])]),
            node("pm", vec![dep("c", &[None])]),
            node("b", vec![]),
            node("c", vec![]),
            node("d", vec![dep("f", &[None]), dep("e", &[None])]),
            node("e", vec![]),
            node("f", vec![]),
            node("x", vec![]),
        ]},
        "target_directory": "/ws/target",
        "workspace_root": "/ws",
    })
    .to_string()
}

fn names(pkgs: &[&Package]) -> Vec<String> {
    pkgs.iter().map(|p| p.name.clone()).collect()
}

#[test]
fn graph_is_parsed() {
    let g = parse_graph(&graph_json()).unwrap();
    assert_eq!(g.packages.len(), 10);
    assert_eq!(
        g.members,
        HashSet::from(["app-id".into(), "tool-id".into()])
    );
    assert_eq!(g.target_dir, Some(PathBuf::from("/ws/target")));
    assert_eq!(g.workspace_root, Some(PathBuf::from("/ws")));
    let pm = g.package("pm-id").unwrap();
    assert!(pm.proc_macro);
    assert_eq!(pm.manifest_dir, PathBuf::from("/reg/pm"));
    assert!(g.package("app-id").unwrap().source.is_none());
    // `--no-deps` output has no resolve graph.
    assert!(parse_graph(r#"{"packages":[],"workspace_members":[],"resolve":null}"#).is_err());
    assert!(parse_graph("not json").is_err());
}

#[test]
fn kinds_follow_the_most_relevant_path() {
    let g = parse_graph(&graph_json()).unwrap();
    let k = classify(&g);
    assert_eq!(k["a-id"], Kind::Normal);
    // Reached normally from `a` and as a dev-dependency's dependency.
    assert_eq!(k["f-id"], Kind::Normal);
    // Proc macros and their dependencies run at build time.
    assert_eq!(k["pm-id"], Kind::Build);
    assert_eq!(k["c-id"], Kind::Build);
    assert_eq!(k["b-id"], Kind::Build);
    assert_eq!(k["d-id"], Kind::Dev);
    assert_eq!(k["e-id"], Kind::Dev);
    // A dependency's dev-dependency is never built.
    assert!(!k.contains_key("x-id"));
}

#[test]
fn selection_filters() {
    let g = parse_graph(&graph_json()).unwrap();
    let k = classify(&g);
    let all = select(&g, &k, &DepsArgs::default()).unwrap();
    assert_eq!(names(&all), ["a", "b", "c", "d", "e", "f", "pm"]);

    let direct = DepsArgs {
        direct: true,
        ..DepsArgs::default()
    };
    assert_eq!(
        names(&select(&g, &k, &direct).unwrap()),
        ["a", "b", "d", "pm"]
    );

    let only = DepsArgs {
        only: s(&["f", "c@1.0.0"]),
        ..DepsArgs::default()
    };
    assert_eq!(names(&select(&g, &k, &only).unwrap()), ["c", "f"]);

    // --direct and --dep combine (each named crate must be direct).
    let both = DepsArgs {
        direct: true,
        only: s(&["pm", "a"]),
        ..DepsArgs::default()
    };
    assert_eq!(names(&select(&g, &k, &both).unwrap()), ["a", "pm"]);

    let missing = |spec: &str| DepsArgs {
        only: s(&[spec]),
        ..DepsArgs::default()
    };
    assert!(select(&g, &k, &missing("nope")).is_err());
    assert!(select(&g, &k, &missing("a@9.9.9")).is_err());
    let err = select(&g, &k, &missing("app")).unwrap_err();
    assert!(err.contains("workspace member"), "{err}");
    // In the lockfile but never built (a dependency's dev-dependency).
    let err = select(&g, &k, &missing("x")).unwrap_err();
    assert!(err.contains("not used by the workspace"), "{err}");

    // `--dep` of a transitive dependency with --direct selects nothing: an
    // error rather than an empty run.
    let transitive = DepsArgs {
        direct: true,
        only: s(&["a", "f"]),
        ..DepsArgs::default()
    };
    let err = select(&g, &k, &transitive).unwrap_err();
    assert!(
        err.contains("`--dep f` is not a direct dependency"),
        "{err}"
    );
}

#[test]
fn graph_shaping_flags_reach_cargo_metadata() {
    let args = s(&[
        "--manifest-path",
        "x/Cargo.toml",
        "--all-targets",
        "--features=a,b",
        "-F",
        "c",
        "--locked",
        "-p",
        "foo",
        "--release",
        "--",
        "--offline",
    ]);
    assert_eq!(
        metadata_args(&args),
        s(&[
            "--manifest-path",
            "x/Cargo.toml",
            "--features=a,b",
            "-F",
            "c",
            "--locked"
        ])
    );
}

#[test]
fn attached_short_flags_reach_cargo_metadata() {
    // `-Fextra` enables an optional dependency; dropping it would leave that
    // dependency out of the graph and so unselected.
    let args = s(&[
        "-Fextra",
        "-Zbuild-std",
        "-F",
        "x",
        "--all-targets",
        "-p",
        "foo",
    ]);
    assert_eq!(
        metadata_args(&args),
        s(&["-Fextra", "-Zbuild-std", "-F", "x"])
    );
}

#[test]
fn double_dash_is_never_a_flag_value() {
    // `-F --` must not take `--` as the feature list and then pass the
    // arguments after it (meant for rustc) on to cargo metadata.
    assert_eq!(
        metadata_args(&s(&["--locked", "-F", "--", "-Zfoo", "--features=x"])),
        s(&["--locked"])
    );
    assert_eq!(
        metadata_args(&s(&["--manifest-path", "--", "--offline"])),
        Vec::<String>::new()
    );
    assert_eq!(
        clean_args(&s(&["-r", "--target", "--", "--target-dir", "t"])),
        s(&["--release"])
    );
}

#[test]
fn clean_targets_the_same_artifact_directories() {
    let args = s(&[
        "--manifest-path=x/Cargo.toml",
        "-r",
        "--target",
        "wasm32-unknown-unknown",
        "--target=x86_64-unknown-linux-gnu",
        "--profile",
        "bench",
        "--target-dir",
        "t",
        "--all-targets",
        "--features",
        "f",
        "--",
        "--release",
    ]);
    assert_eq!(
        clean_args(&args),
        s(&[
            "--manifest-path=x/Cargo.toml",
            "--release",
            "--target",
            "wasm32-unknown-unknown",
            "--target=x86_64-unknown-linux-gnu",
            "--profile",
            "bench",
            "--target-dir",
            "t",
        ])
    );
}

#[test]
fn build_environment_keeps_only_the_allowlist() {
    let env: Vec<(OsString, OsString)> = [
        ("PATH", "/bin"),
        ("HOME", "/home/u"),
        ("RUSTUP_TOOLCHAIN", "nightly"),
        ("LC_ALL", "C"),
        ("CARGO_PROFILE_DEV_DEBUG", "0"),
        ("CARGO_TERM_COLOR", "always"),
        ("GITHUB_TOKEN", "ghp_secret"),
        ("AWS_SECRET_ACCESS_KEY", "secret"),
        ("CARGO_REGISTRY_TOKEN", "secret"),
        ("CARGO_REGISTRIES_PRIVATE_TOKEN", "secret"),
        ("CARGO_HTTP_PROXY", "http://user:pw@proxy"),
        ("SSH_AUTH_SOCK", "/tmp/agent"),
        ("RUSTC_WORKSPACE_WRAPPER", "/x"),
        ("SAN_SARIF_DIR", "/elsewhere"),
        ("DATABASE_URL", "postgres://u:pw@db"),
    ]
    .iter()
    .map(|(k, v)| (OsString::from(k), OsString::from(v)))
    .collect();
    let kept = |keep: &[String]| -> Vec<String> {
        scrubbed_env(env.clone(), keep)
            .into_iter()
            .map(|(k, _)| k.into_string().unwrap())
            .collect()
    };
    assert_eq!(
        kept(&[]),
        s(&[
            "PATH",
            "HOME",
            "RUSTUP_TOOLCHAIN",
            "LC_ALL",
            "CARGO_PROFILE_DEV_DEBUG",
            "CARGO_TERM_COLOR"
        ])
    );
    assert!(kept(&s(&["DATABASE_URL"])).contains(&"DATABASE_URL".to_string()));
}

#[test]
fn dep_info_lists_source_files() {
    let text = "/t/out/app-1.d: src/lib.rs /reg/x/src/a\\ b.rs\n\n\
                /t/out/libapp-1.rmeta: src/lib.rs /reg/x/src/a\\ b.rs\n\n\
                src/lib.rs:\n/reg/x/src/a\\ b.rs:\n\n# env-dep:SAN_SARIF_DIR\n";
    assert_eq!(
        parse_dep_info(text),
        [
            PathBuf::from("src/lib.rs"),
            PathBuf::from("/reg/x/src/a b.rs")
        ]
    );
}

#[test]
fn dep_info_is_found_next_to_the_artifact() {
    let dir = std::env::temp_dir().join(format!(
        "cargo-san-depinfo-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("foo-0123.d"), "").unwrap();
    fs::write(dir.join("pm-99.d"), "").unwrap();
    assert_eq!(
        dep_info_path(&dir.join("libfoo-0123.rmeta")),
        Some(dir.join("foo-0123.d"))
    );
    assert_eq!(
        dep_info_path(&dir.join("libpm-99.dylib")),
        Some(dir.join("pm-99.d"))
    );
    assert_eq!(
        dep_info_path(&dir.join("pm-99.dll")),
        Some(dir.join("pm-99.d"))
    );
    assert_eq!(dep_info_path(&dir.join("libbar-1.rmeta")), None);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn unsafe_is_counted_in_package_files_only() {
    let base = std::env::temp_dir().join(format!(
        "cargo-san-geiger-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let pkg = base.join("pkg");
    fs::create_dir_all(pkg.join("src")).unwrap();
    fs::write(
        pkg.join("src/lib.rs"),
        "mod m;\npub unsafe fn f() {}\npub fn g() { unsafe { f() } }\n\
         #[cfg(test)] mod tests { #[test] fn t() { unsafe { super::f() } } }\n",
    )
    .unwrap();
    fs::write(pkg.join("src/m.rs"), "unsafe impl Send for super::S {}\n").unwrap();
    fs::write(pkg.join("src/broken.rs"), "fn (\n").unwrap();
    fs::write(base.join("outside.rs"), "pub fn h() { unsafe {} }\n").unwrap();
    let sources: BTreeSet<PathBuf> = [
        pkg.join("src/lib.rs"),
        pkg.join("src/m.rs"),
        pkg.join("src/broken.rs"),
        pkg.join("Cargo.toml"),
        base.join("outside.rs"),
    ]
    .into();
    let c = count_unsafe(&sources, &pkg, &[pkg.join("src/lib.rs")]);
    assert_eq!(c.functions, 1);
    assert!(c.exprs >= 1);
    assert_eq!(c.impls, 1);
    assert_eq!(c.files, 3);
    assert_eq!(c.errors, 1);
    assert!(!c.forbids_unsafe);

    fs::write(
        pkg.join("src/lib.rs"),
        "#![forbid(unsafe_code)]\npub fn g() {}\n",
    )
    .unwrap();
    let c = count_unsafe(
        &[pkg.join("src/lib.rs")].into(),
        &pkg,
        &[pkg.join("src/lib.rs")],
    );
    assert_eq!(c.total(), 0);
    assert!(c.forbids_unsafe);
    fs::remove_dir_all(&base).unwrap();
}

fn report(name: &str, unsafe_exprs: u64, levels: &[Level]) -> DepReport {
    DepReport {
        package: Package {
            id: format!("{name}-id"),
            name: name.into(),
            version: "1.0.0".into(),
            source: Some(CRATES_IO_SRC.into()),
            manifest_dir: PathBuf::from(format!("/reg/{name}")),
            proc_macro: false,
        },
        kind: Kind::Normal,
        unsafe_counts: UnsafeCounts {
            exprs: unsafe_exprs,
            ..UnsafeCounts::default()
        },
        findings: levels
            .iter()
            .enumerate()
            .map(|(i, &level)| Record {
                path: PathBuf::from(format!("/reg/{name}/src/lib.rs")),
                start_line: i as u32 + 1,
                start_column: 1,
                end_line: i as u32 + 1,
                end_column: 4,
                rule_id: "box_from_raw".into(),
                level,
                message: "msg".into(),
                id: String::new(),
                detail: String::new(),
                hidden: false,
                silent: false,
            })
            .map(|r| (r, 1))
            .collect(),
    }
}

#[test]
fn ranking_puts_findings_before_unsafe_counts() {
    let mut r = vec![
        report("lots-of-unsafe", 500, &[]),
        report("one-warning", 1, &[Level::Warning]),
        report("two-notes", 0, &[Level::Note, Level::Note]),
        report("error", 3, &[Level::Error]),
        report("safe", 0, &[]),
        report("alpha", 500, &[]),
    ];
    rank(&mut r);
    let order: Vec<&str> = r.iter().map(|r| r.package.name.as_str()).collect();
    assert_eq!(
        order,
        [
            "error",
            "two-notes",
            "one-warning",
            "alpha",
            "lots-of-unsafe",
            "safe"
        ]
    );
}

#[test]
fn table_lists_unsafe_dependencies_and_summarizes_the_rest() {
    let mut safe = report("safe", 0, &[]);
    safe.unsafe_counts.forbids_unsafe = true;
    let reports = vec![report("hot", 7, &[Level::Error, Level::Warning]), safe];
    let table = render_table(&reports);
    let lines: Vec<&str> = table.lines().collect();
    assert!(lines[0].starts_with("#  crate"), "{table}");
    let row: Vec<&str> = lines[1].split_whitespace().collect();
    assert_eq!(
        row,
        [
            "1", "hot", "1.0.0", "normal", "7", "0", "7", "0", "0", "0", "2", "1", "1", "0"
        ]
    );
    assert_eq!(
        lines[2],
        "1 more with no unsafe code and no findings: safe 1.0.0 (forbids unsafe)"
    );
    assert_eq!(
        render_table(&[report("safe", 0, &[])]).lines().next(),
        Some("No unsafe code or san findings in the analyzed dependencies.")
    );

    let findings = render_findings(&reports);
    assert!(findings.contains("hot 1.0.0 (crates.io):"), "{findings}");
    assert!(
        findings.contains("  error    src/lib.rs:1:1  [san::box_from_raw] msg"),
        "{findings}"
    );
    let mut reports = reports;
    reports[0].findings[0].0.id = "san1-abc".into();
    assert!(render_findings(&reports).contains("msg\n           id san1-abc\n"));
}

#[test]
fn sources_are_described_without_credentials_or_local_paths() {
    let mut p = report("x", 0, &[]).package;
    assert_eq!(source_description(&p), "crates.io");
    p.source = None;
    assert_eq!(source_description(&p), "path dependency");
    p.source = Some("git+https://user:ghp_tok@github.com/o/r?branch=main#abc123".into());
    assert_eq!(source_description(&p), "git https://github.com/o/r abc123");
    p.source = Some("sparse+https://tok@reg.example.com/index/?token=secret".into());
    assert_eq!(source_description(&p), "registry https://reg.example.com");
    p.source = Some("registry+https://reg.example.com/git-index?key=s#frag".into());
    assert_eq!(source_description(&p), "registry https://reg.example.com");
    // Local registries and git repositories: no path.
    p.source = Some("registry+file:///home/me/vendor-index".into());
    assert_eq!(source_description(&p), "registry (local)");
    p.source = Some("git+file:///home/me/src/repo?rev=x#abc123".into());
    assert_eq!(source_description(&p), "git (local) abc123");
    p.source = Some("directory+/home/me/vendor".into());
    assert_eq!(source_description(&p), "other source");
    // A token in a registry index path never shows.
    p.source = Some("sparse+https://reg.example.com/t/s3cr3t-token/index/".into());
    assert_eq!(source_description(&p), "registry https://reg.example.com");
    p.source = Some("registry+https://u:pw@reg.example.com:8443/t/tok/index".into());
    assert_eq!(
        source_description(&p),
        "registry https://reg.example.com:8443"
    );
    let url = |u| public_url(u).map(|u| u.to_string());
    assert_eq!(url("https://a@h"), Some("https://h".into()));
    assert_eq!(url("https://a@h/x/y?q#f"), Some("https://h/x/y".into()));
    assert_eq!(public_url("https://h/x").unwrap().origin(), "https://h");
    assert_eq!(public_url("FILE:///x"), None);
    assert_eq!(public_url("/x/y"), None);
    assert_eq!(public_url("https://@/x"), None);

    // The whole description (also used in the SARIF log) carries no token.
    let mut hot = report("hot", 1, &[Level::Note]);
    hot.package.source = Some("sparse+https://reg.example.com/t/s3cr3t-token/index/".into());
    let log = render_sarif(&[hot], true, &[]);
    assert!(!log.contains("s3cr3t"), "{log}");
}

#[test]
fn sarif_locates_findings_per_dependency() {
    let mut hot = report("hot", 7, &[Level::Error, Level::Warning]);
    // A finding outside the package (e.g. build-script output) has no
    // location rather than an absolute path.
    hot.findings[1].0.path = PathBuf::from("/secret/target/out/gen.rs");
    let mut local = report("local", 2, &[Level::Note]);
    local.package.source = None;
    local.package.manifest_dir = PathBuf::from("/home/me/private/local");
    local.findings[0].0.path = PathBuf::from("/home/me/private/local/src/a b.rs");
    let text = render_sarif(&[hot, local], false, &[(Level::Error, "incomplete".into())]);
    assert!(
        !text.contains("/secret") && !text.contains("/home/me"),
        "{text}"
    );
    let v: Value = serde_json::from_str(&text).unwrap();
    let run = &v["runs"][0];
    assert_eq!(v["version"], "2.1.0");
    assert_eq!(run["automationDetails"]["id"], "san-deps/");
    assert_eq!(run["invocations"][0]["executionSuccessful"], false);
    assert_eq!(
        run["invocations"][0]["toolExecutionNotifications"][0]["message"]["text"],
        "incomplete"
    );
    let bases = &run["originalUriBaseIds"];
    assert_eq!(
        bases["hot-1.0.0"]["uri"],
        "https://docs.rs/crate/hot/1.0.0/source/"
    );
    assert!(bases["local-1.0.0"].get("uri").is_none());
    assert_eq!(
        bases["local-1.0.0"]["description"]["text"],
        "local 1.0.0 (path dependency)"
    );

    let results = run["results"].as_array().unwrap();
    assert_eq!(results.len(), 3);
    let loc = &results[0]["locations"][0]["physicalLocation"];
    assert_eq!(loc["artifactLocation"]["uri"], "src/lib.rs");
    assert_eq!(loc["artifactLocation"]["uriBaseId"], "hot-1.0.0");
    assert_eq!(loc["region"]["startLine"], 1);
    assert_eq!(results[0]["level"], "error");
    assert_eq!(results[0]["properties"]["dependency"], "hot@1.0.0");
    assert!(results[1].get("locations").is_none());
    assert_eq!(
        results[2]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "src/a%20b.rs"
    );
    // One rule entry per rule used; indexes point at it.
    let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0]["id"], "box_from_raw");
    assert!(results.iter().all(|r| r["ruleIndex"] == 0));

    let deps = run["properties"]["dependencies"].as_array().unwrap();
    assert_eq!(deps[0]["name"], "hot");
    assert_eq!(deps[0]["unsafe"]["total"], 7);
    assert_eq!(deps[0]["findings"]["error"], 1);
    assert_eq!(deps[1]["source"], "path dependency");
}

#[test]
fn hidden_findings_and_copies_are_logged_but_counted_as_printed() {
    let mut hot = report("hot", 1, &[Level::Warning, Level::Warning]);
    hot.findings[0].0.id = "san1-a".into();
    hot.findings[0].1 = 2;
    hot.findings[1].0.hidden = true;
    let text = render_sarif(std::slice::from_ref(&hot), true, &[]);
    let v: Value = serde_json::from_str(&text).unwrap();
    let results = v["runs"][0]["results"].as_array().unwrap();
    assert_eq!(results.len(), 2);
    assert_eq!(results[0]["occurrenceCount"], 2);
    assert_eq!(
        results[0]["partialFingerprints"][san_sarif::FINGERPRINT_KEY],
        "san1-a"
    );
    assert_eq!(v["runs"][0]["properties"]["dependencies"][0]["findings"]["total"], 1);
    assert_eq!(render_findings(&[hot]).matches("box_from_raw").count(), 1);
}

#[test]
fn findings_outside_the_package_show_no_local_path() {
    let mut r = report("hot", 1, &[Level::Warning]);
    r.findings[0].0.path = PathBuf::from("/home/me/target/debug/build/hot-1/out/bindings.rs");
    let text = render_findings(&[r]);
    assert!(
        text.contains("  warning  <outside the package>/bindings.rs:1:1  [san::box_from_raw]"),
        "{text}"
    );
    assert!(!text.contains("/home/me"), "{text}");
}
