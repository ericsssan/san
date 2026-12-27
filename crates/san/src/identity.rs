//! Identifiers for findings that stay the same across runs.
//!
//! An identifier is a hash of what the finding is about, not where it sits:
//! the package, crate and file, the rule and contract, the enclosing item, the
//! flagged source text without whitespace, and, for repeats of all of those,
//! the order in which they appear. Line and column numbers are not part of it,
//! so edits elsewhere in the file leave it alone.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use rustc_hir::def::DefKind;
use rustc_middle::ty::TyCtxt;
use rustc_middle::ty::print::{with_no_trimmed_paths, with_no_visible_paths};
use rustc_span::{FileName, Span};

use crate::Finding;

/// A finding with its identifier and its explanation.
pub struct Diagnostic {
    pub finding: Finding,
    pub id: String,
    /// Lines for a maintainer; empty for findings without a contract.
    pub detail: Vec<String>,
}

/// The crate's items, for naming the one that encloses a finding.
pub struct Identities<'tcx> {
    tcx: TyCtxt<'tcx>,
    items: Vec<(Span, String)>,
}

impl<'tcx> Identities<'tcx> {
    pub fn new(tcx: TyCtxt<'tcx>) -> Self {
        let items = tcx
            .hir_crate_items(())
            .definitions()
            .filter(|&id| {
                matches!(
                    tcx.def_kind(id),
                    DefKind::Fn
                        | DefKind::AssocFn
                        | DefKind::Const { .. }
                        | DefKind::AssocConst { .. }
                        | DefKind::Static { .. }
                        | DefKind::Impl { .. }
                        | DefKind::Trait
                        | DefKind::Struct
                        | DefKind::Enum
                        | DefKind::Union
                        | DefKind::Mod
                        | DefKind::Macro(..)
                )
            })
            .map(|id| {
                let span = tcx.hir_span_with_body(tcx.local_def_id_to_hir_id(id));
                let path = with_no_visible_paths!(with_no_trimmed_paths!(
                    tcx.def_path_str(id.to_def_id())
                ));
                (span, path)
            })
            .collect();
        Identities { tcx, items }
    }

    /// Identify each `(contract, finding, explanation)`, keeping the order.
    /// `kind` separates identifiers of different lists.
    pub fn assign(
        &self,
        kind: &str,
        entries: Vec<(Option<&str>, Finding, Vec<String>)>,
    ) -> Vec<Diagnostic> {
        let keys: Vec<Vec<String>> = entries
            .iter()
            .map(|(contract, f, _)| self.key(kind, f, contract.unwrap_or_default()))
            .collect();
        // Repeats are numbered in source order, whatever order they arrive in.
        let mut order: Vec<usize> = (0..entries.len()).collect();
        order.sort_by_key(|&i| (entries[i].1.span.lo(), entries[i].1.span.hi()));
        let mut repeats: HashMap<&[String], usize> = HashMap::new();
        let mut ids = vec![String::new(); entries.len()];
        for i in order {
            let n = repeats.entry(&keys[i]).or_insert(0);
            ids[i] = hash(&keys[i], *n);
            *n += 1;
        }
        entries
            .into_iter()
            .zip(ids)
            .map(|((_, finding, detail), id)| Diagnostic { finding, id, detail })
            .collect()
    }

    fn key(&self, kind: &str, finding: &Finding, contract: &str) -> Vec<String> {
        let sm = self.tcx.sess.source_map();
        // The innermost position written in this crate: a finding inside
        // another crate's macro belongs to the call of that macro.
        let mut span = finding.span;
        while sm.lookup_source_file(span.lo()).is_imported() {
            let Some(outer) = span.parent_callsite() else { break };
            span = outer;
        }
        let item = self
            .items
            .iter()
            .filter(|(s, _)| s.lo() <= span.lo() && span.hi() <= s.hi())
            .min_by_key(|(s, path)| (s.hi().0 - s.lo().0, path))
            .map(|(_, path)| path.clone())
            .unwrap_or_default();
        let env = |k: &str| std::env::var(k).unwrap_or_default();
        vec![
            kind.to_string(),
            env("CARGO_PKG_NAME"),
            self.tcx.crate_name(rustc_hir::def_id::LOCAL_CRATE).to_string(),
            self.file(span),
            finding.rule_id.to_string(),
            contract.to_string(),
            item,
            normalize(&sm.span_to_snippet(span).unwrap_or_default()),
        ]
    }

    /// The file of `span`, relative to the package so that the checkout's
    /// location does not matter. A file outside the package (build-script
    /// output, in a directory whose name changes) is known by its name.
    fn file(&self, span: Span) -> String {
        let FileName::Real(real) = &self.tcx.sess.source_map().lookup_source_file(span.lo()).name
        else {
            return String::new();
        };
        let Some(path) = real.local_path() else { return String::new() };
        let canonical = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        let relative = std::env::var_os("CARGO_MANIFEST_DIR")
            .map(|dir| canonical(&PathBuf::from(dir)))
            .and_then(|dir| canonical(path).strip_prefix(dir).ok().map(Path::to_path_buf))
            .unwrap_or_else(|| path.file_name().map(PathBuf::from).unwrap_or_default());
        relative.to_string_lossy().replace('\\', "/")
    }
}

/// Source text as far as identity goes: without whitespace or trailing commas,
/// and for a whole item only its header, so that edits inside its body do not
/// rename the finding.
fn normalize(snippet: &str) -> String {
    let is_item = ["impl", "unsafe impl", "pub ", "fn ", "unsafe fn", "struct ", "extern "]
        .iter()
        .any(|k| snippet.starts_with(k));
    let text = match snippet.split_once('{') {
        Some((header, _)) if is_item => header,
        _ => snippet,
    };
    let text: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    text.replace(",)", ")").replace(",]", "]").replace(",}", "}")
}

/// `san1-` and 64 bits of FNV-1a over the parts. Written out here because
/// identifiers are stored in baselines, so the hash must never change.
fn hash(parts: &[String], repeat: usize) -> String {
    let repeat = repeat.to_string();
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for part in parts.iter().chain([&repeat]) {
        for byte in part.bytes().chain([0]) {
            h = (h ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3);
        }
    }
    format!("san1-{h:016x}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_does_not_change_the_text() {
        assert_eq!(normalize("v.set_len(n)"), normalize("v.set_len(\n        n,\n    )"));
        assert_eq!(normalize("unsafe impl Send for X {\n  }"), "unsafeimplSendforX");
        assert_eq!(normalize("f(S { a: 1 })"), "f(S{a:1})");
    }

    #[test]
    fn hash_is_fixed() {
        let parts = ["a".to_string(), "bc".to_string()];
        assert_eq!(hash(&parts, 0), hash(&parts, 0));
        assert_ne!(hash(&parts, 0), hash(&parts, 1));
        assert_ne!(hash(&parts, 0), hash(&["ab".to_string(), "c".to_string()], 0));
    }
}
