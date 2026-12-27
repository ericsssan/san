//! Identifiers for findings that stay the same across runs.
//!
//! An identifier is a hash of what the finding is about, not where it sits:
//! the package, crate and file, the rule and contract, the enclosing item, the
//! tokens of the flagged source text, and, for repeats of all of those,
//! the order in which they appear. Line and column numbers are not part of it,
//! so edits elsewhere in the file leave it alone.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use rustc_hir::def::DefKind;
use rustc_lexer::{FrontmatterAllowed, TokenKind};
use rustc_middle::ty::TyCtxt;
use rustc_middle::ty::print::{with_no_trimmed_paths, with_no_visible_paths};
use rustc_span::{FileName, Span};
use sha2::{Digest, Sha256};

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

/// Source text as far as identity goes: its tokens, so that layout and
/// comments do not count, without trailing commas, and for a whole item only
/// its header, so that edits inside its body do not rename the finding.
fn normalize(snippet: &str) -> String {
    let is_item = ["impl", "unsafe impl", "pub ", "fn ", "unsafe fn", "struct ", "extern "]
        .iter()
        .any(|k| snippet.starts_with(k));
    let mut tokens: Vec<&str> = Vec::new();
    let mut at = 0;
    for token in rustc_lexer::tokenize(snippet, FrontmatterAllowed::No) {
        let end = at + token.len as usize;
        let text = &snippet[at..end];
        at = end;
        match token.kind {
            TokenKind::Whitespace
            | TokenKind::LineComment { .. }
            | TokenKind::BlockComment { .. } => continue,
            TokenKind::OpenBrace if is_item => break,
            TokenKind::CloseParen | TokenKind::CloseBracket | TokenKind::CloseBrace
                if tokens.last() == Some(&",") =>
            {
                tokens.pop();
            }
            _ => {}
        }
        tokens.push(text);
    }
    tokens.join(" ")
}

/// `san1-` and 128 bits of SHA-256 over the parts, each preceded by its length.
/// The source text is the analyzed code's choice, so a cheaper hash would let
/// new code be written to match an identifier already in a baseline.
/// Identifiers are stored in baselines: this must never change.
fn hash(parts: &[String], repeat: usize) -> String {
    let repeat = repeat.to_string();
    let mut sha = Sha256::new();
    for part in parts.iter().chain([&repeat]) {
        sha.update((part.len() as u64).to_le_bytes());
        sha.update(part.as_bytes());
    }
    let hex: String = sha.finalize().iter().take(16).map(|b| format!("{b:02x}")).collect();
    format!("san1-{hex}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_tokens_count() {
        assert_eq!(normalize("v.set_len(n)"), normalize("v.set_len(\n  /* why */ n, // so\n)"));
        assert_ne!(normalize("f(\"a b\")"), normalize("f(\"ab\")"));
        assert_eq!(normalize("unsafe impl Send for X {\n  }"), "unsafe impl Send for X");
        assert_eq!(normalize("f(S { a: 1, })"), "f ( S { a : 1 } )");
    }

    #[test]
    fn hash_is_fixed() {
        let parts = ["a".to_string(), "bc".to_string()];
        assert_eq!(hash(&parts, 0).len(), "san1-".len() + 32);
        assert_ne!(hash(&parts, 0), hash(&parts, 1));
        assert_ne!(hash(&parts, 0), hash(&["ab".to_string(), "c".to_string()], 0));
    }
}
