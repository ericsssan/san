//! Dependency selection shared by `cargo san --deps` and `san-driver`.
//!
//! In dependency mode `cargo san` runs the whole build through `san-driver`
//! (`RUSTC_WRAPPER`, not `RUSTC_WORKSPACE_WRAPPER`), so the driver sees
//! every crate cargo compiles. It analyzes only the packages listed in a
//! selection file, whose path `cargo san` passes in [`SELECT_ENV`]; every
//! other crate (workspace members, unselected dependencies, build scripts) is
//! handed to the real `rustc` untouched. The standard library is never
//! compiled by cargo (it ships prebuilt in the sysroot), so it is never
//! re-analyzed; with `-Zbuild-std` its crates are not in the selection either.
//!
//! The file has one line per selected package: the record-file stem the
//! driver must use for that package's findings, a tab, and the package's
//! manifest directory (escaped like record fields).

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::{canonical, escape_field, unescape_field};

/// Path of the selection file. Set by `cargo san --deps`; when unset the
/// driver analyzes every crate it is run on (the normal workspace mode).
pub const SELECT_ENV: &str = "SAN_DEPS_SELECT";

/// One package to analyze.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selected {
    /// Record-file stem for this package's findings (unique per package, so
    /// two versions of one crate never share a stem).
    pub stem: String,
    /// The package's manifest directory (`CARGO_MANIFEST_DIR`).
    pub manifest_dir: PathBuf,
}

/// Write the selection file (fails if `path` already exists).
pub fn write_selection(path: &Path, selected: &[Selected]) -> io::Result<()> {
    let mut text = String::new();
    for s in selected {
        text.push_str(&escape_field(&s.stem));
        text.push('\t');
        text.push_str(&escape_field(&s.manifest_dir.to_string_lossy()));
        text.push('\n');
    }
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    io::Write::write_all(&mut f, text.as_bytes())
}

/// Parse a selection file written by [`write_selection`]. Malformed lines
/// are skipped.
pub fn parse_selection(text: &str) -> Vec<Selected> {
    text.lines()
        .filter_map(|line| {
            let (stem, dir) = line.split_once('\t')?;
            let stem = unescape_field(stem)?;
            let dir = unescape_field(dir)?;
            (!stem.is_empty() && !dir.is_empty()).then(|| Selected {
                stem,
                manifest_dir: PathBuf::from(dir),
            })
        })
        .collect()
}

/// The stem to use for the package in `manifest_dir`, if it is selected.
/// Directories are compared with symlinks resolved.
pub fn lookup<'a>(selected: &'a [Selected], manifest_dir: &Path) -> Option<&'a str> {
    let dir = canonical(manifest_dir);
    selected
        .iter()
        .find(|s| s.manifest_dir == manifest_dir || canonical(&s.manifest_dir) == dir)
        .map(|s| s.stem.as_str())
}

/// Whether `crate_name` is a build script (`build_script_build`, or the
/// name cargo derives from a custom `build = "..."` path). Build scripts of
/// dependencies run at build time but are not part of the program, so
/// dependency mode never analyzes them.
pub fn is_build_script(crate_name: &str) -> bool {
    crate_name.starts_with("build_script_")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selection_round_trip() {
        let dir = std::env::temp_dir().join(format!(
            "san-deps-select-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&dir).unwrap();
        let file = dir.join("select");
        let sel = vec![
            Selected {
                stem: "d0_serde".into(),
                manifest_dir: PathBuf::from("/reg/serde-1.0.0"),
            },
            Selected {
                stem: "d1_odd".into(),
                manifest_dir: PathBuf::from("/a dir/with\ttab"),
            },
        ];
        write_selection(&file, &sel).unwrap();
        // Never overwrites an existing file.
        assert!(write_selection(&file, &sel).is_err());
        let back = parse_selection(&fs::read_to_string(&file).unwrap());
        assert_eq!(back, sel);
        assert_eq!(
            lookup(&back, Path::new("/reg/serde-1.0.0")),
            Some("d0_serde")
        );
        assert_eq!(lookup(&back, Path::new("/reg/serde-1.0.1")), None);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn malformed_lines_are_skipped() {
        let sel = parse_selection("no-tab\n\t/x\nstem\t\nok\t/y\nbad\\q\t/z\n");
        assert_eq!(
            sel,
            vec![Selected {
                stem: "ok".into(),
                manifest_dir: PathBuf::from("/y")
            }]
        );
    }

    #[test]
    fn build_scripts_are_recognised() {
        assert!(is_build_script("build_script_build"));
        assert!(is_build_script("build_script_main"));
        assert!(!is_build_script("buildscript"));
        assert!(!is_build_script("serde"));
    }
}
