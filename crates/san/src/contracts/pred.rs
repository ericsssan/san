//! Value predicates: the subset of Rust boolean expressions a contract
//! requirement is written in.
//!
//! ```text
//! pred  := or
//! or    := and ("||" and)*
//! and   := atom ("&&" atom)*
//! atom  := "(" pred ")" | "audit" | term cmp term | term "in" bound (".." | "..=") bound
//! cmp   := "!=" | "<" | "<="
//! term  := param | param ".len()" | param ".capacity()" | bound
//! bound := integer | Type "::MIN" | Type "::MAX"
//! ```
//!
//! `param` is a parameter name of the function (`self` included). An integer
//! is decimal or `0x` hex, `_` separators allowed, optionally negative.
//! `Type::MIN` / `Type::MAX` name the bounds of an integer type: a primitive
//! (`u8`, `i64`, ...) or a generic parameter of the function, read from the
//! call's generic arguments (`T::MAX` in `<u32>::unchecked_cast::<T>`).
//! `audit` is a requirement that can't be checked: it never holds.

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pred {
    /// Can't be checked; reported at every call.
    Audit,
    Cmp(Term, CmpOp, Term),
    /// `term in lo..=hi` (a `lo..hi` range is stored with `hi - 1`).
    In(Term, Bound, Bound),
    And(Box<Pred>, Box<Pred>),
    Or(Box<Pred>, Box<Pred>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmpOp {
    Ne,
    Lt,
    Le,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Term {
    Param(String),
    /// `param.len()`
    Len(String),
    /// `param.capacity()`
    Capacity(String),
    Bound(Bound),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Bound {
    Int(i128),
    /// `Type::MIN`
    Min(String),
    /// `Type::MAX`
    Max(String),
    /// `Type::MAX - 1`, from the exclusive end of `lo..Type::MAX`.
    MaxMinusOne(String),
}

impl Pred {
    /// Every parameter name the predicate mentions.
    pub fn params(&self, out: &mut Vec<String>) {
        match self {
            Pred::Audit => {}
            Pred::Cmp(a, _, b) => {
                a.param(out);
                b.param(out);
            }
            Pred::In(t, ..) => t.param(out),
            Pred::And(a, b) | Pred::Or(a, b) => {
                a.params(out);
                b.params(out);
            }
        }
    }

    /// Every type named by a `Type::MIN` / `Type::MAX` bound.
    pub fn types(&self, out: &mut Vec<String>) {
        let mut bound = |b: &Bound| match b {
            Bound::Int(_) => {}
            Bound::Min(t) | Bound::Max(t) | Bound::MaxMinusOne(t) => out.push(t.clone()),
        };
        match self {
            Pred::Audit => {}
            Pred::Cmp(a, _, b) => {
                for t in [a, b] {
                    if let Term::Bound(x) = t {
                        bound(x);
                    }
                }
            }
            Pred::In(t, lo, hi) => {
                if let Term::Bound(x) = t {
                    bound(x);
                }
                bound(lo);
                bound(hi);
            }
            Pred::And(a, b) | Pred::Or(a, b) => {
                a.types(out);
                b.types(out);
            }
        }
    }

    /// The predicate contains an `audit` that every evaluation leaves unknown.
    pub fn has_audit(&self) -> bool {
        match self {
            Pred::Audit => true,
            Pred::Cmp(..) | Pred::In(..) => false,
            Pred::And(a, b) | Pred::Or(a, b) => a.has_audit() || b.has_audit(),
        }
    }
}

impl Term {
    fn param(&self, out: &mut Vec<String>) {
        match self {
            Term::Param(p) | Term::Len(p) | Term::Capacity(p) => out.push(p.clone()),
            Term::Bound(_) => {}
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError(pub String);

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Ident(String),
    Int(i128),
    Ne,
    Le,
    Lt,
    AndAnd,
    OrOr,
    DotDot,
    DotDotEq,
    Dot,
    PathSep,
    LParen,
    RParen,
    Minus,
}

fn lex(src: &str) -> Result<Vec<Tok>, ParseError> {
    let b = src.as_bytes();
    let mut i = 0;
    let mut out = Vec::new();
    let err = |m: String| Err(ParseError(m));
    while i < b.len() {
        let c = b[i];
        let rest = &src[i..];
        if c.is_ascii_whitespace() {
            i += 1;
        } else if c.is_ascii_alphabetic() || c == b'_' {
            let n = rest.find(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_')).unwrap_or(rest.len());
            out.push(Tok::Ident(rest[..n].to_string()));
            i += n;
        } else if c.is_ascii_digit() {
            let n = rest.find(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_')).unwrap_or(rest.len());
            let lit = rest[..n].replace('_', "");
            let v = match lit.strip_prefix("0x").or_else(|| lit.strip_prefix("0X")) {
                Some(hex) => i128::from_str_radix(hex, 16),
                None => lit.parse::<i128>(),
            };
            match v {
                Ok(v) => out.push(Tok::Int(v)),
                Err(_) => return err(format!("bad integer `{}`", &rest[..n])),
            }
            i += n;
        } else {
            let (tok, n) = if rest.starts_with("!=") {
                (Tok::Ne, 2)
            } else if rest.starts_with("<=") {
                (Tok::Le, 2)
            } else if rest.starts_with("&&") {
                (Tok::AndAnd, 2)
            } else if rest.starts_with("||") {
                (Tok::OrOr, 2)
            } else if rest.starts_with("..=") {
                (Tok::DotDotEq, 3)
            } else if rest.starts_with("..") {
                (Tok::DotDot, 2)
            } else if rest.starts_with("::") {
                (Tok::PathSep, 2)
            } else {
                match c {
                    b'<' => (Tok::Lt, 1),
                    b'.' => (Tok::Dot, 1),
                    b'(' => (Tok::LParen, 1),
                    b')' => (Tok::RParen, 1),
                    b'-' => (Tok::Minus, 1),
                    _ => return err(format!("unexpected `{}`", rest.chars().next().unwrap())),
                }
            };
            out.push(tok);
            i += n;
        }
    }
    Ok(out)
}

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    fn peek_at(&self, k: usize) -> Option<&Tok> {
        self.toks.get(self.pos + k)
    }

    fn bump(&mut self) -> Option<Tok> {
        let t = self.toks.get(self.pos).cloned();
        self.pos += 1;
        t
    }

    fn eat(&mut self, t: &Tok) -> bool {
        if self.peek() == Some(t) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect(&mut self, t: &Tok) -> Result<(), ParseError> {
        if self.eat(t) { Ok(()) } else { Err(ParseError(format!("expected {t:?}, found {:?}", self.peek()))) }
    }

    fn or(&mut self) -> Result<Pred, ParseError> {
        let mut lhs = self.and()?;
        while self.eat(&Tok::OrOr) {
            let rhs = self.and()?;
            lhs = Pred::Or(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn and(&mut self) -> Result<Pred, ParseError> {
        let mut lhs = self.atom()?;
        while self.eat(&Tok::AndAnd) {
            let rhs = self.atom()?;
            lhs = Pred::And(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn atom(&mut self) -> Result<Pred, ParseError> {
        if self.eat(&Tok::LParen) {
            let p = self.or()?;
            self.expect(&Tok::RParen)?;
            return Ok(p);
        }
        if matches!(self.peek(), Some(Tok::Ident(s)) if s == "audit") {
            self.pos += 1;
            return Ok(Pred::Audit);
        }
        let lhs = self.term()?;
        if matches!(self.peek(), Some(Tok::Ident(s)) if s == "in") {
            self.pos += 1;
            let lo = self.bound()?;
            let inclusive = match self.bump() {
                Some(Tok::DotDotEq) => true,
                Some(Tok::DotDot) => false,
                t => return Err(ParseError(format!("expected `..` or `..=`, found {t:?}"))),
            };
            let hi = self.bound()?;
            let hi = if inclusive {
                hi
            } else {
                match hi {
                    Bound::Int(v) => Bound::Int(v - 1),
                    Bound::Max(t) => Bound::MaxMinusOne(t),
                    _ => return Err(ParseError("exclusive range must end in an integer or `T::MAX`".into())),
                }
            };
            return Ok(Pred::In(lhs, lo, hi));
        }
        let op = match self.bump() {
            Some(Tok::Ne) => CmpOp::Ne,
            Some(Tok::Lt) => CmpOp::Lt,
            Some(Tok::Le) => CmpOp::Le,
            t => return Err(ParseError(format!("expected `!=`, `<`, `<=` or `in`, found {t:?}"))),
        };
        let rhs = self.term()?;
        Ok(Pred::Cmp(lhs, op, rhs))
    }

    fn term(&mut self) -> Result<Term, ParseError> {
        match (self.peek(), self.peek_at(1)) {
            (Some(Tok::Ident(_)), Some(Tok::PathSep)) | (Some(Tok::Int(_) | Tok::Minus), _) => {
                return Ok(Term::Bound(self.bound()?));
            }
            _ => {}
        }
        let Some(Tok::Ident(name)) = self.bump() else {
            return Err(ParseError(format!("expected a parameter, found {:?}", self.toks.get(self.pos - 1))));
        };
        if self.eat(&Tok::Dot) {
            let method = match self.bump() {
                Some(Tok::Ident(m)) => m,
                t => return Err(ParseError(format!("expected `len` or `capacity`, found {t:?}"))),
            };
            self.expect(&Tok::LParen)?;
            self.expect(&Tok::RParen)?;
            return match method.as_str() {
                "len" => Ok(Term::Len(name)),
                "capacity" => Ok(Term::Capacity(name)),
                m => Err(ParseError(format!("unsupported method `.{m}()`; only `.len()` and `.capacity()`"))),
            };
        }
        Ok(Term::Param(name))
    }

    fn bound(&mut self) -> Result<Bound, ParseError> {
        let neg = self.eat(&Tok::Minus);
        match self.bump() {
            Some(Tok::Int(v)) => Ok(Bound::Int(if neg { -v } else { v })),
            Some(Tok::Ident(ty)) if !neg => {
                self.expect(&Tok::PathSep)?;
                match self.bump() {
                    Some(Tok::Ident(c)) if c == "MIN" => Ok(Bound::Min(ty)),
                    Some(Tok::Ident(c)) if c == "MAX" => Ok(Bound::Max(ty)),
                    t => Err(ParseError(format!("expected `MIN` or `MAX`, found {t:?}"))),
                }
            }
            t => Err(ParseError(format!("expected an integer or `Type::MIN`/`Type::MAX`, found {t:?}"))),
        }
    }
}

pub fn parse(src: &str) -> Result<Pred, ParseError> {
    let mut p = Parser { toks: lex(src)?, pos: 0 };
    let pred = p.or()?;
    if p.pos != p.toks.len() {
        return Err(ParseError(format!("unexpected {:?} after the predicate", p.peek())));
    }
    Ok(pred)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Pred {
        parse(s).unwrap_or_else(|e| panic!("{s}: {e}"))
    }

    #[test]
    fn parses_comparisons() {
        assert_eq!(p("x != 0"), Pred::Cmp(Term::Param("x".into()), CmpOp::Ne, Term::Bound(Bound::Int(0))));
        assert_eq!(
            p("mid <= self.len()"),
            Pred::Cmp(Term::Param("mid".into()), CmpOp::Le, Term::Len("self".into()))
        );
        assert_eq!(
            p("new_len <= self.capacity()"),
            Pred::Cmp(Term::Param("new_len".into()), CmpOp::Le, Term::Capacity("self".into()))
        );
        assert_eq!(p("i < -0x1_0"), Pred::Cmp(Term::Param("i".into()), CmpOp::Lt, Term::Bound(Bound::Int(-16))));
    }

    #[test]
    fn parses_ranges_and_connectives() {
        let scalar = p("i in 0..=0xD7FF || i in 0xE000..=0x10FFFF");
        let Pred::Or(a, b) = scalar else { panic!() };
        assert_eq!(*a, Pred::In(Term::Param("i".into()), Bound::Int(0), Bound::Int(0xD7FF)));
        assert_eq!(*b, Pred::In(Term::Param("i".into()), Bound::Int(0xE000), Bound::Int(0x10FFFF)));
        assert_eq!(p("x in 0..10"), Pred::In(Term::Param("x".into()), Bound::Int(0), Bound::Int(9)));
        assert_eq!(
            p("self in T::MIN..=T::MAX"),
            Pred::In(Term::Param("self".into()), Bound::Min("T".into()), Bound::Max("T".into()))
        );
        // && binds tighter than ||.
        let Pred::Or(_, rhs) = p("a != 0 || b != 0 && (c < 3)") else { panic!() };
        assert!(matches!(*rhs, Pred::And(..)));
        assert_eq!(p("audit"), Pred::Audit);
        assert!(p("x != 0 && audit").has_audit());
    }

    #[test]
    fn rejects_what_it_cannot_evaluate() {
        for bad in ["", "x", "x == 0", "x > 0", "x.is_null()", "x != 0 &&", "x in 0..", "(x != 0", "x != 0 y"] {
            assert!(parse(bad).is_err(), "{bad} should not parse");
        }
    }
}
