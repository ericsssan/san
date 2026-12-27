//! Identifiers for findings that stay the same across runs.
//!
//! An identifier is a hash of what the finding is about, not where it sits:
//! the package, crate and file, the rule and contract, the enclosing item, the
//! tokens of the flagged source text, and, for repeats of all of those,
//! the order in which they appear. Line and column numbers are not part of it,
//! so edits elsewhere in the file leave it alone.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use rustc_hir::def::DefKind;
use rustc_lexer::{FrontmatterAllowed, TokenKind};
use rustc_middle::ty::TyCtxt;
use rustc_middle::ty::print::{with_no_trimmed_paths, with_no_visible_paths};
use rustc_span::{BytePos, FileName, Span};
use sha2::{Digest, Sha256};

use crate::Finding;

/// A finding with its identifier and its explanation.
pub struct Diagnostic {
    pub finding: Finding,
    pub id: String,
    /// One key per macro expansion that reaches this finding; empty for code
    /// outside macros.
    pub uses: Vec<String>,
    /// Lines for a maintainer; empty for findings without a contract.
    pub detail: Vec<String>,
}

/// The crate's items, for naming the one that encloses a finding.
pub struct Identities<'tcx> {
    tcx: TyCtxt<'tcx>,
    items: Vec<(Span, String)>,
    /// Where each HIR item starts and ends, to tell a finding on a whole item.
    item_spans: HashSet<(BytePos, BytePos)>,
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
        let all = tcx.hir_crate_items(());
        let item_spans = (all.free_items().map(|i| i.hir_id()))
            .chain(all.impl_items().map(|i| i.hir_id()))
            .chain(all.trait_items().map(|i| i.hir_id()))
            .chain(all.foreign_items().map(|i| i.hir_id()))
            .flat_map(|id| [tcx.hir_span(id), tcx.hir_span_with_body(id)])
            .map(|span| (span.lo(), span.hi()))
            .collect();
        Identities { tcx, items, item_spans }
    }

    /// Identify each `(contract, finding, explanation, spans)`, keeping the
    /// order; `spans` are the copies of the finding merged into this one.
    /// `kind` separates identifiers of different lists.
    pub fn assign(
        &self,
        kind: &str,
        entries: Vec<(Option<&str>, Finding, Vec<String>, Vec<Span>)>,
    ) -> Vec<Diagnostic> {
        let keys: Vec<Vec<String>> = entries
            .iter()
            .map(|(contract, f, _, _)| self.key(kind, f, contract.unwrap_or_default()))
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
            .map(|((_, finding, detail, spans), id)| Diagnostic {
                finding,
                id,
                uses: self.uses(&spans),
                detail,
            })
            .collect()
    }

    /// A key for each expansion among `spans`: the chain of macro call sites
    /// it came through. The same use gets the same key in every target that
    /// compiles it. Expansions with one chain (a repetition) are numbered.
    fn uses(&self, spans: &[Span]) -> Vec<String> {
        let mut expansions = HashSet::new();
        let mut chains: HashMap<Vec<String>, usize> = HashMap::new();
        let mut uses = Vec::new();
        for &span in spans {
            if !span.from_expansion() || !expansions.insert(span.ctxt()) {
                continue;
            }
            let chain: Vec<String> = std::iter::successors(span.parent_callsite(), |s| {
                s.parent_callsite()
            })
            .map(|s| {
                let at = self.tcx.sess.source_map().lookup_char_pos(s.lo());
                format!("{}:{}:{}", self.file(s), at.line, at.col.0)
            })
            .collect();
            let n = chains.entry(chain.clone()).or_insert(0);
            uses.push(hash(&chain, *n));
            *n += 1;
        }
        uses.sort();
        uses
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
            normalize(
                &sm.span_to_snippet(span).unwrap_or_default(),
                self.item_spans.contains(&(span.lo(), span.hi())),
            ),
        ]
    }

    /// The file of `span`, relative to the package so that the checkout's
    /// location does not matter. Build-script output is named relative to
    /// `OUT_DIR`, whose own name changes between builds; any other file outside
    /// the package is known by its name.
    fn file(&self, span: Span) -> String {
        let FileName::Real(real) = &self.tcx.sess.source_map().lookup_source_file(span.lo()).name
        else {
            return String::new();
        };
        let Some(path) = real.local_path() else { return String::new() };
        let canonical = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        let under = |var: &str| {
            let dir = canonical(&PathBuf::from(std::env::var_os(var)?));
            canonical(path).strip_prefix(dir).ok().map(Path::to_path_buf)
        };
        let relative = under("OUT_DIR")
            .map(|p| Path::new("OUT_DIR").join(p))
            .or_else(|| under("CARGO_MANIFEST_DIR"))
            .unwrap_or_else(|| path.file_name().map(PathBuf::from).unwrap_or_default());
        relative.to_string_lossy().replace('\\', "/")
    }
}

/// Source text as far as identity goes: its tokens, so that layout and
/// comments do not count, without trailing commas. A finding on a whole item
/// keeps only the item's header, so that edits to its body or initializer do
/// not rename it.
fn normalize(snippet: &str, is_item: bool) -> String {
    let mut tokens: Vec<&str> = Vec::new();
    let mut at = 0;
    // Open `(`, `[` and `<` in an item header, and open braces inside them
    // (const arguments, where `<` and `>` compare).
    let (mut depth, mut braces) = (0_u32, 0_u32);
    for token in rustc_lexer::tokenize(snippet, FrontmatterAllowed::No) {
        let end = at + token.len as usize;
        let text = &snippet[at..end];
        at = end;
        match token.kind {
            TokenKind::Whitespace
            | TokenKind::LineComment { .. }
            | TokenKind::BlockComment { .. } => continue,
            _ => {}
        }
        if is_item {
            match token.kind {
                TokenKind::OpenBrace if depth == 0 => break,
                TokenKind::Eq if depth == 0 => break,
                TokenKind::OpenBrace => braces += 1,
                TokenKind::CloseBrace => braces = braces.saturating_sub(1),
                TokenKind::OpenParen | TokenKind::OpenBracket => depth += 1,
                TokenKind::CloseParen | TokenKind::CloseBracket => depth = depth.saturating_sub(1),
                TokenKind::Lt if braces == 0 => depth += 1,
                // Not the `>` of `->`.
                TokenKind::Gt if braces == 0 && tokens.last() != Some(&"-") => {
                    depth = depth.saturating_sub(1);
                }
                _ => {}
            }
        }
        if matches!(
            token.kind,
            TokenKind::CloseParen | TokenKind::CloseBracket | TokenKind::CloseBrace
        ) && tokens.last() == Some(&",")
        {
            tokens.pop();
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
        let same = |a, b| assert_eq!(normalize(a, false), normalize(b, false));
        same("v.set_len(n)", "v.set_len(\n  /* why */ n, // so\n)");
        assert_ne!(normalize("f(\"a b\")", false), normalize("f(\"ab\")", false));
        assert_eq!(normalize("f(S { a: 1, })", false), "f ( S { a : 1 } )");
    }

    /// Only the caller knows what is an item, not the first word of the text.
    #[test]
    fn code_is_never_cut_as_an_item() {
        for receiver in ["impls", "impl_vec", "pub_list", "fn_table", "extern_buf"] {
            let call = |n| normalize(&format!("{receiver}.set_len({{ {n} }})"), false);
            assert_ne!(call(1), call(2), "{receiver}");
        }
    }

    #[test]
    fn items_keep_their_header() {
        for (item, header) in [
            ("unsafe impl Send for X {\n  }", "unsafe impl Send for X"),
            ("pub(crate) fn f() -> u8 { 1 }", "pub ( crate ) fn f ( ) - > u8"),
            ("async fn f(x: [u8; 2]) { x; }", "async fn f ( x : [ u8 ; 2 ] )"),
            ("pub unsafe trait T: Sized { fn f(); }", "pub unsafe trait T : Sized"),
            ("enum E { A, B }", "enum E"),
            ("impl S<{ 1 < 2 }> { fn f() {} }", "impl S < { 1 < 2 } >"),
            (
                "impl<F: Fn() -> u8, T: I<A = u8>> S<F, T> {}",
                "impl < F : Fn ( ) - > u8 , T : I < A = u8 > > S < F , T >",
            ),
            ("static mut N: u8 = 1;", "static mut N : u8"),
        ] {
            assert_eq!(normalize(item, true), header);
        }
    }

    #[test]
    fn hash_is_fixed() {
        let parts = ["a".to_string(), "bc".to_string()];
        assert_eq!(hash(&parts, 0).len(), "san1-".len() + 32);
        assert_ne!(hash(&parts, 0), hash(&parts, 1));
        assert_ne!(hash(&parts, 0), hash(&["ab".to_string(), "c".to_string()], 0));
    }
}
