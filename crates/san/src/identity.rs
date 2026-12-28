//! Identifiers for findings that stay the same across runs.
//!
//! An identifier is a hash of what the finding is about, not where it sits:
//! the package, crate and file, the rule and contract, the analyzed item, the
//! tokens of the flagged source text and of the macro calls it was expanded
//! from, the functions called there and the unproven requirements. Line and
//! column numbers are not part of it, so edits elsewhere in the file leave it
//! alone. Findings that agree on all of these share an identifier; a baseline
//! comparison counts them.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use rustc_hir::def_id::DefId;
use rustc_lexer::{FrontmatterAllowed, TokenKind};
use rustc_middle::ty::TyCtxt;
use rustc_middle::ty::print::{with_no_trimmed_paths, with_no_visible_paths};
use rustc_span::hygiene::ExpnKind;
use rustc_span::{BytePos, FileName, Span};
use sha2::{Digest, Sha256};

use crate::contracts::Contract;
use crate::{Finding, Severity};

/// One finding as a checker emitted it, with its identifier and explanation.
/// Copies of one source position (a macro used twice, say) are separate ones;
/// [`for_display`] groups them.
pub struct Diagnostic {
    pub finding: Finding,
    pub id: String,
    /// The contract the finding reports, if any.
    pub contract: Option<&'static Contract>,
    /// Lines for a maintainer; empty for findings without a contract.
    pub detail: Vec<String>,
    /// Another rule reports the same code, so this one is logged and compared
    /// but not printed.
    pub hidden: bool,
    /// Only a comparison with a baseline shows this: a call to an `unsafe fn`
    /// that no rule reports.
    pub silent: bool,
}

/// The findings printed for one rule and contract at one source position.
pub struct Shown<'a> {
    /// The first of the most severe copies.
    pub diagnostic: &'a Diagnostic,
    /// The identifiers of all the copies.
    pub ids: Vec<&'a str>,
}

/// `diagnostics` as they are printed: without the hidden and silent ones, and
/// once per position.
pub fn for_display(diagnostics: &[Diagnostic]) -> Vec<Shown<'_>> {
    let rank = |d: &Diagnostic| match d.finding.severity {
        Severity::Error => 2,
        Severity::Warning => 1,
        Severity::Info => 0,
    };
    let mut shown: Vec<Shown<'_>> = Vec::new();
    let mut at = HashMap::new();
    for d in diagnostics.iter().filter(|d| !d.hidden && !d.silent) {
        let f = &d.finding;
        // Two contracts can share a name, so the contract itself is the key.
        let contract = d.contract.map(std::ptr::from_ref);
        let key = (f.rule_id, f.span.lo(), f.span.hi(), contract);
        let i = *at.entry(key).or_insert_with(|| {
            shown.push(Shown { diagnostic: d, ids: Vec::new() });
            shown.len() - 1
        });
        if rank(d) > rank(shown[i].diagnostic) {
            shown[i].diagnostic = d;
        }
        shown[i].ids.push(&d.id);
    }
    for s in &mut shown {
        s.ids.sort_unstable();
        s.ids.dedup();
    }
    shown
}

/// What an identifier is made of besides the finding itself.
pub struct Subject<'a> {
    /// The body or item that was analyzed.
    pub item: DefId,
    pub contract: Option<&'a str>,
    /// The functions called at the flagged position.
    pub callees: &'a [String],
    /// The contract requirements that are not proven there.
    pub unproven: &'a [String],
}

/// Computes identifiers for one crate's findings.
pub struct Identities<'tcx> {
    tcx: TyCtxt<'tcx>,
    /// Where each HIR item starts and ends, to tell a finding on a whole item.
    item_spans: HashSet<(BytePos, BytePos)>,
}

impl<'tcx> Identities<'tcx> {
    pub fn new(tcx: TyCtxt<'tcx>) -> Self {
        let all = tcx.hir_crate_items(());
        let item_spans = (all.free_items().map(|i| i.hir_id()))
            .chain(all.impl_items().map(|i| i.hir_id()))
            .chain(all.trait_items().map(|i| i.hir_id()))
            .chain(all.foreign_items().map(|i| i.hir_id()))
            .flat_map(|id| [tcx.hir_span(id), tcx.hir_span_with_body(id)])
            .map(|span| (span.lo(), span.hi()))
            .collect();
        Identities { tcx, item_spans }
    }

    /// The identifier of `finding`. `kind` separates identifiers of different
    /// lists.
    pub fn id(&self, kind: &str, finding: &Finding, subject: &Subject<'_>) -> String {
        let sm = self.tcx.sess.source_map();
        let text = |span: Span| sm.span_to_snippet(span).unwrap_or_default();
        let imported = |span: Span| sm.lookup_source_file(span.lo()).is_imported();
        // The innermost position written in this crate: a finding inside
        // another crate's macro belongs to the call of that macro.
        let mut span = finding.span;
        while imported(span) {
            let Some(outer) = span.parent_callsite() else { break };
            span = outer;
        }
        // The macro calls written in this crate that the finding was expanded
        // from: their arguments can change what the flagged text means.
        let mut calls = Vec::new();
        let mut at = finding.span;
        while at.from_expansion() {
            let expansion = at.ctxt().outer_expn_data();
            at = expansion.call_site;
            if matches!(expansion.kind, ExpnKind::Macro(..)) && !imported(at) {
                calls.push(normalize(&text(at), false));
            }
        }
        // A closure is named by the function around it: its own number would
        // change when another closure is added above it.
        let item = self.tcx.typeck_root_def_id(subject.item);
        let item = with_no_visible_paths!(with_no_trimmed_paths!(self.tcx.def_path_str(item)));
        let item = unnumbered(&item);
        let env = |k: &str| std::env::var(k).unwrap_or_default();
        hash(&[
            kind.to_string(),
            env("CARGO_PKG_NAME"),
            self.tcx.crate_name(rustc_hir::def_id::LOCAL_CRATE).to_string(),
            self.file(span),
            finding.rule_id.to_string(),
            subject.contract.unwrap_or_default().to_string(),
            item,
            normalize(&text(span), self.item_spans.contains(&(span.lo(), span.hi()))),
            calls.join("\n"),
            unnumbered(&subject.callees.join("\n")),
            subject.unproven.join("\n"),
        ])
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

/// `path` without the numbers of the closures and constants it goes through:
/// an item declared inside one has them in its path, and they change when
/// another closure or constant is added above.
fn unnumbered(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let mut rest = path;
    while let Some(at) = rest.find('#') {
        let (head, tail) = rest.split_at(at);
        let digits = tail[1..].len() - tail[1..].trim_start_matches(|c: char| c.is_ascii_digit()).len();
        let numbered = (head.ends_with("{closure") || head.ends_with("{constant"))
            && tail[1 + digits..].starts_with('}');
        out.push_str(head);
        if !numbered {
            out.push('#');
        }
        rest = if numbered { &tail[1 + digits..] } else { &tail[1..] };
    }
    out.push_str(rest);
    out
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
fn hash(parts: &[String]) -> String {
    let mut sha = Sha256::new();
    for part in parts {
        sha.update((part.len() as u64).to_le_bytes());
        sha.update(part.as_bytes());
    }
    let hex: String = sha.finalize().iter().take(16).map(|b| format!("{b:02x}")).collect();
    format!("san1-{hex}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn diagnostic(rule_id: &'static str, severity: Severity, id: &str) -> Diagnostic {
        Diagnostic {
            finding: Finding {
                rule_id,
                severity,
                span: rustc_span::DUMMY_SP,
                message: id.to_owned(),
            },
            id: id.to_owned(),
            contract: None,
            detail: Vec::new(),
            hidden: false,
            silent: false,
        }
    }

    #[test]
    fn display_keeps_the_most_severe_finding_per_key() {
        for (lower, higher) in [
            (Severity::Info, Severity::Warning),
            (Severity::Warning, Severity::Error),
            (Severity::Info, Severity::Error),
        ] {
            for severities in [[lower, higher], [higher, lower]] {
                let diagnostics = [
                    diagnostic("example", severities[0], "first"),
                    diagnostic("example", severities[1], "second"),
                ];
                let shown = for_display(&diagnostics);
                assert_eq!(shown.len(), 1);
                assert_eq!(shown[0].diagnostic.finding.severity, higher);
                assert_eq!(shown[0].ids, ["first", "second"]);
            }
        }
    }

    #[test]
    fn display_keeps_first_key_position_and_first_finding_at_max_severity() {
        let diagnostics = [
            diagnostic("example", Severity::Info, "info"),
            diagnostic("other", Severity::Warning, "other"),
            diagnostic("example", Severity::Error, "first error"),
            diagnostic("example", Severity::Error, "later error"),
        ];
        let shown = for_display(&diagnostics);
        assert_eq!(shown.len(), 2);
        assert!(std::ptr::eq(shown[0].diagnostic, &diagnostics[2]));
        assert!(std::ptr::eq(shown[1].diagnostic, &diagnostics[1]));
    }

    #[test]
    fn closure_numbers_do_not_count() {
        assert_eq!(unnumbered("f::{closure#12}::g"), "f::{closure}::g");
        assert_eq!(unnumbered("<f::{constant#0}::S as T>::m"), "<f::{constant}::S as T>::m");
        assert_eq!(unnumbered("f::{impl#1}::r#type"), "f::{impl#1}::r#type");
    }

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
        assert_eq!(hash(&parts).len(), "san1-".len() + 32);
        assert_ne!(hash(&parts), hash(&["ab".to_string(), "c".to_string()]));
    }
}
