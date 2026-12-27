//! Evaluating contract requirements at a call, and the checker that does it.
//!
//! A requirement evaluates to one of three outcomes against the dataflow
//! state before the call:
//!
//! * **Proven**: the facts (or constant arguments) show it holds; silent.
//! * **Violated**: they show it can't hold (a constant `0` for `x != 0`, a
//!   value proven to lie outside a required range); reported as an error.
//! * **Unknown**: neither; reported as a warning.
//!
//! The predicates map onto facts the dataflow already tracks:
//!
//! | predicate              | facts                                                   |
//! |------------------------|---------------------------------------------------------|
//! | `x != k`               | constant `x`; `nonzero` (k = 0); bounds that exclude `k` |
//! | `x != y`               | constants; `locals_are_ne`                              |
//! | `i < c.len()`, `n <= c.len()` | A matching guard from a resolved length accessor or slice/string metadata, on `c` or on the `Vec` that `c` is a full view of |
//! | `n <= c.capacity()` | For `Vec::set_len`, zero, one on a receiver proven nonempty by `Vec::is_empty`, or a guard using `Vec::capacity` or `Vec::len` on the same receiver |
//! | `x < k`, `x <= k`, `x in a..=b` | constants; the range of the local's integer type, narrowed by `const_lower` / `const_upper` for unsigned locals |
//! | signed cast range | signed comparison bounds can also prove that the range fits |
//!
//! Without a state (the block is unreachable, or the backstop's no-facts
//! pass) every requirement is Unknown.

use std::collections::HashMap;

use rustc_hir::def_id::DefId;
use rustc_middle::mir::{Body, Operand, TerminatorKind};
use rustc_middle::ty::print::with_no_trimmed_paths;
use rustc_middle::ty::{self, GenericArgs, Ty, TyCtxt};
use rustc_span::Spanned;

use super::pred::{Bound, CmpOp, Pred, Term};
use super::{Contract, ContractSet};
use crate::analysis::transfer::operand_local;
use crate::analysis::{BlockState, FlowResults};
use crate::{Checker, Finding, Severity};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Proven,
    Violated,
    Unknown,
}

impl Outcome {
    fn and(self, other: Outcome) -> Outcome {
        use Outcome::*;
        match (self, other) {
            (Violated, _) | (_, Violated) => Violated,
            (Proven, Proven) => Proven,
            _ => Unknown,
        }
    }

    fn or(self, other: Outcome) -> Outcome {
        use Outcome::*;
        match (self, other) {
            (Proven, _) | (_, Proven) => Proven,
            (Violated, Violated) => Violated,
            _ => Unknown,
        }
    }
}

/// The range of an integer type named in a contract (`u8`, `isize`, ...),
/// clamped to `i128` (the evaluator's value type: `u128::MAX` is read as
/// `i128::MAX`, which is conservative for every check made with it).
/// `usize`/`isize` have the target's pointer width, `pointer_bits`, not the
/// host's: on a 32-bit target `usize::MAX` is `u32::MAX`.
pub fn int_range_of_name(name: &str, pointer_bits: u32) -> Option<(i128, i128)> {
    let bits = |s: &str| -> Option<u32> {
        match s {
            "size" => Some(pointer_bits),
            _ => s.parse().ok().filter(|b| matches!(b, 8 | 16 | 32 | 64 | 128)),
        }
    };
    if let Some(b) = name.strip_prefix('u').and_then(bits) {
        let max = if b >= 127 { i128::MAX } else { (1i128 << b) - 1 };
        return Some((0, max));
    }
    if let Some(b) = name.strip_prefix('i').and_then(bits) {
        return Some(if b == 128 { (i128::MIN, i128::MAX) } else { (-(1i128 << (b - 1)), (1i128 << (b - 1)) - 1) });
    }
    None
}

fn int_range_of_ty<'tcx>(tcx: TyCtxt<'tcx>, ty: Ty<'tcx>) -> Option<(i128, i128)> {
    match ty.kind() {
        ty::Int(_) | ty::Uint(_) => int_range_of_name(&ty.to_string(), pointer_bits(tcx)),
        _ => None,
    }
}

/// Pointer width of the target being compiled for.
pub(super) fn pointer_bits(tcx: TyCtxt<'_>) -> u32 {
    tcx.data_layout.pointer_size().bits() as u32
}

/// One call being checked against one contract.
struct Call<'a, 'tcx> {
    tcx: TyCtxt<'tcx>,
    body: &'a Body<'tcx>,
    state: &'a BlockState,
    args: &'a [Spanned<Operand<'tcx>>],
    callee: rustc_hir::def_id::DefId,
    generic_args: GenericArgs<'tcx>,
    /// Parameter name → argument index.
    params: HashMap<String, usize>,
}

/// A closed interval; `None` ends are unknown.
#[derive(Clone, Copy)]
struct Interval {
    lo: Option<i128>,
    hi: Option<i128>,
}

impl Interval {
    const UNKNOWN: Interval = Interval { lo: None, hi: None };

    fn point(v: i128) -> Interval {
        Interval { lo: Some(v), hi: Some(v) }
    }
}

impl<'a, 'tcx> Call<'a, 'tcx> {
    fn arg(&self, name: &str) -> Option<&'a Operand<'tcx>> {
        self.params.get(name).and_then(|&i| self.args.get(i)).map(|a| &a.node)
    }

    /// The value of a constant integer operand, sign-extended for signed
    /// types. A `u128` above `i128::MAX` is not representable: `None`.
    fn const_value(&self, op: &Operand<'tcx>) -> Option<i128> {
        let Operand::Constant(c) = op else { return None };
        let si = c.const_.try_to_scalar_int()?;
        match op.ty(self.body, self.tcx).kind() {
            ty::Int(_) => Some(si.to_int(si.size())),
            ty::Uint(_) | ty::Char | ty::Bool => i128::try_from(si.to_uint(si.size())).ok(),
            _ => None,
        }
    }

    /// What the facts say about the value of parameter `name`.
    fn param_interval(&self, name: &str) -> Interval {
        let Some(op) = self.arg(name) else { return Interval::UNKNOWN };
        if let Some(v) = self.const_value(op) {
            return Interval::point(v);
        }
        let Some(l) = operand_local(op) else { return Interval::UNKNOWN };
        // The value lies in its type's range (`u8` widened to `u32` always
        // fits), narrowed by the bound facts. Those are only maintained for
        // unsigned values.
        let ty = self.body.local_decls[l].ty;
        let Some((mut lo, mut hi)) = int_range_of_ty(self.tcx, ty) else { return Interval::UNKNOWN };
        // `u128::MAX` is clamped to `i128::MAX`: as an upper bound on a
        // value that would understate it.
        let mut hi_known = !matches!(ty.kind(), ty::Uint(ty::UintTy::U128));
        if matches!(ty.kind(), ty::Uint(_)) {
            if let Some(&v) = self.state.const_lower.get(&l) {
                lo = lo.max(i128::from(v));
            }
            if self.state.local_is_nonzero(l) {
                lo = lo.max(1);
            }
            if let Some(&v) = self.state.const_upper.get(&l) {
                hi = hi.min(i128::from(v));
                hi_known = true;
            }
        }
        Interval { lo: Some(lo), hi: hi_known.then_some(hi) }
    }

    /// What the facts add to the type of parameter `name`: a constant, or a
    /// range narrower than the type's.
    fn known_value(&self, name: &str) -> Option<String> {
        let op = self.arg(name)?;
        if let Some(v) = self.const_value(op) {
            return Some(format!("the constant {v}"));
        }
        let (min, max) = int_range_of_ty(self.tcx, op.ty(self.body, self.tcx))?;
        let Interval { lo, hi } = self.param_interval(name);
        match (lo.filter(|&v| v > min), hi.filter(|&v| v < max)) {
            (Some(lo), Some(hi)) => Some(format!("known to be in {lo}..={hi}")),
            (Some(lo), None) => Some(format!("known to be at least {lo}")),
            (None, Some(hi)) => Some(format!("known to be at most {hi}")),
            (None, None) => None,
        }
    }

    /// The name of the integer type a contract type name stands for: itself,
    /// a generic parameter's argument, or `Self` of an impl.
    fn int_type_name(&self, ty: &str) -> Option<String> {
        if int_range_of_name(ty, pointer_bits(self.tcx)).is_some() {
            return Some(ty.to_string());
        }
        let resolved = if let Some(idx) = super::generic_index(self.tcx, self.callee, ty) {
            self.generic_args.get(idx)?.as_type()?
        } else if ty == "Self" {
            // `Self` of a method in an impl for a concrete type.
            let parent = self.tcx.opt_parent(self.callee)?;
            if !matches!(self.tcx.def_kind(parent), rustc_hir::def::DefKind::Impl { .. }) {
                return None;
            }
            self.tcx.type_of(parent).instantiate_identity().skip_norm_wip()
        } else {
            return None;
        };
        matches!(resolved.kind(), ty::Int(_) | ty::Uint(_)).then(|| resolved.to_string())
    }

    /// `u128::MAX`, which `int_range_of_name` clamps to `i128::MAX`: every
    /// unsigned value is at most this bound.
    fn is_u128_max(&self, b: &Bound) -> bool {
        matches!(b, Bound::Max(t) if self.int_type_name(t).as_deref() == Some("u128"))
    }

    fn bound(&self, b: &Bound) -> Option<i128> {
        let range = |ty: &str| int_range_of_name(&self.int_type_name(ty)?, pointer_bits(self.tcx));
        match b {
            Bound::Int(v) => Some(*v),
            Bound::Min(t) => range(t).map(|r| r.0),
            Bound::Max(t) => range(t).map(|r| r.1),
            Bound::MaxMinusOne(t) => range(t).map(|r| r.1 - 1),
        }
    }

    fn interval(&self, t: &Term) -> Interval {
        match t {
            Term::Param(p) => self.param_interval(p),
            Term::Bound(b) => self.bound(b).map_or(Interval::UNKNOWN, Interval::point),
            Term::Len(_) | Term::Capacity(_) => Interval::UNKNOWN,
        }
    }

    fn signed_range_fits(&self, term: &Term, interval: Interval, lo: i128, hi: i128) -> bool {
        let Term::Param(name) = term else { return false };
        let Some(local) = self.arg(name).and_then(operand_local) else { return false };
        let Some(&(guard_lo, guard_hi)) = self.state.signed_ranges.get(&local) else { return false };
        let (Some(type_lo), Some(type_hi)) = (interval.lo, interval.hi) else { return false };
        let lower = type_lo.max(guard_lo);
        let upper = type_hi.min(guard_hi);
        lower <= upper && lower >= lo && upper <= hi
    }

    fn eval(&self, pred: &Pred) -> Outcome {
        match pred {
            Pred::Audit => Outcome::Unknown,
            Pred::And(a, b) => self.eval(a).and(self.eval(b)),
            Pred::Or(a, b) => self.eval(a).or(self.eval(b)),
            Pred::In(t, lo_b, hi_b) => {
                let (Some(lo), Some(hi)) = (self.bound(lo_b), self.bound(hi_b)) else {
                    return Outcome::Unknown;
                };
                let v = self.interval(t);
                // An unknown upper end with a known lower one is a `u128` whose
                // `u128::MAX` was clamped (see `param_interval`): unsigned, so
                // within a `u128::MAX` bound.
                let hi_ok = v.hi.is_some_and(|b| b <= hi)
                    || (v.hi.is_none()
                        && v.lo.is_some_and(|a| a >= 0)
                        && self.is_u128_max(hi_b));
                if (v.lo.is_some_and(|a| a >= lo) && hi_ok)
                    || self.signed_range_fits(t, v, lo, hi)
                {
                    Outcome::Proven
                } else if v.hi.is_some_and(|b| b < lo) || v.lo.is_some_and(|a| a > hi) {
                    Outcome::Violated
                } else {
                    Outcome::Unknown
                }
            }
            Pred::Cmp(lhs, op, Term::Len(c)) => self.eval_len(lhs, *op, c),
            Pred::Cmp(Term::Param(index), CmpOp::Le, Term::Capacity(c)) => self.eval_capacity(index, c),
            Pred::Cmp(lhs, op, rhs) => self.eval_cmp(lhs, *op, rhs),
        }
    }

    fn eval_capacity(&self, index: &str, collection: &str) -> Outcome {
        if !crate::items::item(self.tcx, self.callee).is_method(crate::items::VEC, &["set_len"]) {
            return Outcome::Unknown;
        }
        let (Some(index), Some(receiver)) = (self.arg(index), self.arg(collection)) else {
            return Outcome::Unknown;
        };
        if self.const_value(index) == Some(0)
            || self.state.collection_bounds.proves_capacity(self.body, index, receiver)
        {
            Outcome::Proven
        } else {
            Outcome::Unknown
        }
    }

    fn eval_len(&self, lhs: &Term, op: CmpOp, coll_param: &str) -> Outcome {
        let Term::Param(x) = lhs else { return Outcome::Unknown };
        let (Some(index), Some(receiver)) = (self.arg(x), self.arg(coll_param)) else {
            return Outcome::Unknown;
        };
        let proven = (op == CmpOp::Le && self.const_value(index) == Some(0))
            || (matches!(op, CmpOp::Le | CmpOp::Lt)
                && self.state.collection_bounds.proves_length(self.body, index, receiver, op == CmpOp::Lt));
        if proven { Outcome::Proven } else { Outcome::Unknown }
    }

    fn eval_cmp(&self, lhs: &Term, op: CmpOp, rhs: &Term) -> Outcome {
        let (a, b) = (self.interval(lhs), self.interval(rhs));
        match op {
            CmpOp::Ne => {
                if let (Some(x), Some(y)) = (point(a), point(b)) {
                    return if x != y { Outcome::Proven } else { Outcome::Violated };
                }
                let disjoint = a.hi.zip(b.lo).is_some_and(|(ah, bl)| ah < bl)
                    || b.hi.zip(a.lo).is_some_and(|(bh, al)| bh < al);
                if disjoint {
                    return Outcome::Proven;
                }
                // `x != 0` for any integer local (signed ones too) and
                // `x != y` for two locals.
                let local = |t: &Term| match t {
                    Term::Param(p) => self.arg(p).and_then(operand_local),
                    _ => None,
                };
                let zero = |iv: Interval| point(iv) == Some(0);
                let proven = match (local(lhs), local(rhs)) {
                    (Some(x), None) if zero(b) => self.state.local_is_nonzero(x),
                    (None, Some(y)) if zero(a) => self.state.local_is_nonzero(y),
                    (Some(x), Some(y)) => self.state.locals_are_ne(x, y),
                    _ => false,
                };
                if proven { Outcome::Proven } else { Outcome::Unknown }
            }
            CmpOp::Lt | CmpOp::Le => {
                let strict = op == CmpOp::Lt;
                let holds = |x: i128, y: i128| if strict { x < y } else { x <= y };
                if a.hi.zip(b.lo).is_some_and(|(ah, bl)| holds(ah, bl)) {
                    Outcome::Proven
                } else if a.lo.zip(b.hi).is_some_and(|(al, bh)| !holds(al, bh)) {
                    Outcome::Violated
                } else {
                    Outcome::Unknown
                }
            }
        }
    }
}

fn point(iv: Interval) -> Option<i128> {
    match (iv.lo, iv.hi) {
        (Some(a), Some(b)) if a == b => Some(a),
        _ => None,
    }
}

/// The outcome of each requirement of `contract` at one call.
fn evaluate<'tcx>(
    tcx: TyCtxt<'tcx>,
    body: &Body<'tcx>,
    state: Option<&BlockState>,
    contract: &'static Contract,
    callee: rustc_hir::def_id::DefId,
    generic_args: GenericArgs<'tcx>,
    args: &[Spanned<Operand<'tcx>>],
) -> Vec<Outcome> {
    let Some(state) = state else {
        return vec![Outcome::Unknown; contract.requires.len()];
    };
    let params = param_indices(tcx, callee, contract);
    let call = Call { tcx, body, state, args, callee, generic_args, params };
    contract.requires.iter().map(|r| call.eval(&r.pred)).collect()
}

fn param_indices(tcx: TyCtxt<'_>, callee: DefId, contract: &Contract) -> HashMap<String, usize> {
    super::param_names(tcx, callee, contract)
        .into_iter()
        .enumerate()
        .map(|(i, n)| (n, i))
        .collect()
}

/// What a maintainer needs to assess one call: each requirement with its
/// outcome, what is known about the arguments it mentions, and what is left to
/// verify by hand (the lines starting with `verify`).
fn explain<'tcx>(
    tcx: TyCtxt<'tcx>,
    body: &Body<'tcx>,
    state: Option<&BlockState>,
    contract: &'static Contract,
    callee: DefId,
    generic_args: GenericArgs<'tcx>,
    args: &[Spanned<Operand<'tcx>>],
    outcomes: &[Outcome],
) -> Vec<String> {
    let params = param_indices(tcx, callee, contract);
    let call = state.map(|state| Call {
        tcx,
        body,
        state,
        args,
        callee,
        generic_args,
        params: params.clone(),
    });
    let source = |name: &str| -> Option<String> {
        let arg = args.get(*params.get(name)?)?;
        let text = tcx.sess.source_map().span_to_snippet(arg.span).ok()?;
        let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
        // Quoted into diagnostics: no control or text-direction characters.
        let text = san_sarif::printable(&text);
        Some(if text.chars().count() > 80 {
            format!("{}...", text.chars().take(80).collect::<String>())
        } else {
            text
        })
    };
    let mut lines = Vec::new();
    let mut facts = Vec::new();
    let mut verify = Vec::new();
    let mut seen = Vec::new();
    for (r, outcome) in contract.requires.iter().zip(outcomes) {
        let status = match outcome {
            Outcome::Proven => "proven on every path to this call",
            Outcome::Violated => "violated by this call's arguments",
            Outcome::Unknown => "not proven on every path to this call",
        };
        lines.push(format!("requires `{}`: {} ({status})", r.id, r.src));
        let mut names = Vec::new();
        r.pred.params(&mut names);
        names.dedup();
        for name in &names {
            if seen.contains(name) {
                continue;
            }
            seen.push(name.clone());
            let (Some(text), Some(&i)) = (source(name), params.get(name)) else { continue };
            let Some(arg) = args.get(i) else { continue };
            let ty = with_no_trimmed_paths!(arg.node.ty(body, tcx).to_string());
            let known = call.as_ref().and_then(|c| c.known_value(name));
            facts.push(format!(
                "fact: {name} is `{text}`, a `{ty}`{}",
                known.map(|k| format!(", {k}")).unwrap_or_default()
            ));
        }
        let mut types = Vec::new();
        r.pred.types(&mut types);
        types.dedup();
        for ty in types {
            if let Some(resolved) = call.as_ref().and_then(|c| c.int_type_name(&ty)) {
                if resolved != ty {
                    facts.push(format!("fact: {ty} is `{resolved}` at this call"));
                }
            }
        }
        if *outcome != Outcome::Proven {
            let values: Vec<String> = names
                .iter()
                .filter_map(|n| source(n).map(|text| format!("{n} = `{text}`")))
                .collect();
            let with = if values.is_empty() {
                String::new()
            } else {
                format!(" with {}", values.join(", "))
            };
            verify.push(match outcome {
                Outcome::Violated => format!("verify this call: `{}` cannot hold{with}", r.src),
                _ => format!("verify that `{}` holds here{with}", r.src),
            });
        }
    }
    verify.extend(
        contract.unchecked.iter().map(|u| format!("verify (san does not check this): {u}")),
    );
    lines.extend(facts);
    lines.extend(verify);
    lines
}

/// One call to a function whose contract lists preconditions san does not
/// check.
pub struct Obligation {
    contract: &'static Contract,
    /// Whether every requirement is proven. If not, the call has a finding,
    /// which names the unchecked preconditions.
    pub proven: bool,
    pub span: rustc_span::Span,
    pub explanation: Vec<String>,
}

impl Obligation {
    pub fn contract(&self) -> &'static Contract {
        self.contract
    }

    /// The contract and source position: equal for the copies of one call in
    /// several bodies, different for two contracts applied at one position.
    pub fn key(&self) -> (*const Contract, rustc_span::BytePos, rustc_span::BytePos) {
        (self.contract, self.span.lo(), self.span.hi())
    }

    /// The `--unresolved` entry for a proven call.
    pub fn entry(&self) -> Finding {
        let proven: Vec<&str> = self.contract.requires.iter().map(|r| r.id.as_str()).collect();
        Finding {
            rule_id: self.contract.rule.as_str(),
            severity: Severity::Info,
            span: self.span,
            message: format!(
                "`{}` — proven: `{}`; not checked: {}",
                self.contract.name,
                proven.join("`, `"),
                self.contract.unchecked.join("; ")
            ),
        }
    }
}

/// The calls in `body` whose contracts have unchecked preconditions.
pub fn obligations<'tcx>(
    tcx: TyCtxt<'tcx>,
    body: &Body<'tcx>,
    flow: &FlowResults,
) -> Vec<Obligation> {
    let mut obligations = Vec::new();
    for (bb, block) in body.basic_blocks.iter_enumerated() {
        let terminator = &block.terminator;
        let TerminatorKind::Call { func, args, .. } = &terminator.kind else { continue };
        let Some((callee, generic_args)) = func.const_fn_def() else { continue };
        for contract in ContractSet::std().lookup(tcx, callee) {
            if contract.unchecked.is_empty() {
                continue;
            }
            let state = flow.state_before_terminator(tcx, body, bb);
            let outcomes =
                evaluate(tcx, body, state.as_ref(), contract, callee, generic_args, args);
            let explanation = explain(
                tcx,
                body,
                state.as_ref(),
                contract,
                callee,
                generic_args,
                args,
                &outcomes,
            );
            obligations.push(Obligation {
                contract,
                proven: outcomes.iter().all(|&o| o == Outcome::Proven),
                span: terminator.source_info.span,
                explanation,
            });
        }
    }
    obligations
}

/// The finding for a call whose contract isn't proven, if any.
fn check_call<'tcx>(
    tcx: TyCtxt<'tcx>,
    body: &Body<'tcx>,
    state: Option<&BlockState>,
    contract: &'static Contract,
    callee: rustc_hir::def_id::DefId,
    generic_args: GenericArgs<'tcx>,
    args: &[Spanned<Operand<'tcx>>],
    span: rustc_span::Span,
) -> Option<(Finding, Vec<String>, Vec<String>)> {
    let outcomes = evaluate(tcx, body, state, contract, callee, generic_args, args);
    if outcomes.iter().all(|&o| o == Outcome::Proven) {
        return None;
    }
    let mut parts: Vec<&str> = contract
        .requires
        .iter()
        .zip(&outcomes)
        .filter(|(_, o)| **o != Outcome::Proven)
        .map(|(r, _)| r.msg.as_str())
        .collect();
    parts.extend(contract.unchecked.iter().map(String::as_str));
    let mut message = format!("`{}` — {}", contract.name, parts.join("; "));
    let violated: Vec<&str> = contract
        .requires
        .iter()
        .zip(&outcomes)
        .filter(|(_, o)| **o == Outcome::Violated)
        .map(|(r, _)| r.id.as_str())
        .collect();
    if !violated.is_empty() {
        message.push_str(&format!(" (this call's arguments violate `{}`)", violated.join("`, `")));
    }
    let explanation =
        explain(tcx, body, state, contract, callee, generic_args, args, &outcomes);
    let finding = Finding {
        rule_id: contract.rule.as_str(),
        severity: if violated.is_empty() { Severity::Warning } else { Severity::Error },
        span,
        message,
    };
    let unproven = contract
        .requires
        .iter()
        .zip(&outcomes)
        .filter(|(_, o)| **o != Outcome::Proven)
        .map(|(r, _)| r.id.clone())
        .collect();
    Some((finding, explanation, unproven))
}

/// The contract a finding reports, and what to tell a maintainer about it.
pub struct Applied {
    pub contract: &'static Contract,
    pub explanation: Vec<String>,
    /// The ids of the requirements not proven at the call.
    pub unproven: Vec<String>,
}

/// Checks every call against the built-in contracts. Registered twice: once
/// for the complete contracts, which also silence the `unsafe_fn_call`
/// backstop where they apply, and once for the rest.
pub struct ContractChecker {
    complete: bool,
}

impl ContractChecker {
    pub const COMPLETE: ContractChecker = ContractChecker { complete: true };
    pub const PARTIAL: ContractChecker = ContractChecker { complete: false };
}

impl Checker for ContractChecker {
    fn check<'tcx>(&self, tcx: TyCtxt<'tcx>, body: &Body<'tcx>, flow: &FlowResults) -> Vec<Finding> {
        self.check_by_contract(tcx, body, flow).into_iter().map(|(_, f)| f).collect()
    }

    fn check_by_contract<'tcx>(
        &self,
        tcx: TyCtxt<'tcx>,
        body: &Body<'tcx>,
        flow: &FlowResults,
    ) -> Vec<(Option<Applied>, Finding)> {
        let set = ContractSet::std();
        set.debug_validate(tcx);
        let mut findings = Vec::new();
        for (bb, block) in body.basic_blocks.iter_enumerated() {
            let terminator = &block.terminator;
            let TerminatorKind::Call { func, args, .. } = &terminator.kind else { continue };
            let Some((callee, generic_args)) = func.const_fn_def() else { continue };
            let mut state = None;
            for contract in set.lookup(tcx, callee) {
                if contract.complete() != self.complete {
                    continue;
                }
                let state = state.get_or_insert_with(|| flow.state_before_terminator(tcx, body, bb));
                let finding = check_call(
                    tcx,
                    body,
                    state.as_ref(),
                    contract,
                    callee,
                    generic_args,
                    args,
                    terminator.source_info.span,
                );
                findings.extend(finding.map(|(f, explanation, unproven)| {
                    (Some(Applied { contract, explanation, unproven }), f)
                }));
            }
        }
        findings
    }

    fn proves_whole_contract(&self) -> bool {
        self.complete
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collection_proof_follows_resolved_guard_and_receiver() {
        use std::rc::Rc;

        use rustc_driver::{Callbacks, Compilation};
        use rustc_interface::interface::{Compiler, Config};
        use rustc_session::config::Input;
        use rustc_span::FileName;

        struct CheckCapacity(bool);

        impl Callbacks for CheckCapacity {
            fn config(&mut self, config: &mut Config) {
                config.input = Input::Str {
                    name: FileName::Custom("capacity_proof.rs".into()),
                    input: r"
                        pub fn direct(v: &mut Vec<u8>, n: usize) {
                            if n <= v.capacity() { v.truncate(n); }
                        }
                        pub fn same_field(pair: &mut (Vec<u8>, Vec<u8>), n: usize) {
                            if n <= pair.0.capacity() { pair.0.truncate(n); }
                        }
                        pub fn other_field(pair: &mut (Vec<u8>, Vec<u8>), n: usize) {
                            if n <= pair.0.capacity() { pair.1.truncate(n); }
                        }
                        pub fn same_length(pair: &mut (Vec<u8>, Vec<u8>), n: usize) {
                            if n <= pair.0.len() { pair.0.truncate(n); }
                        }
                        pub fn other_length(pair: &mut (Vec<u8>, Vec<u8>), n: usize) {
                            if n <= pair.0.len() { pair.1.truncate(n); }
                        }
                        pub fn same_nonempty(pair: &mut (Vec<u8>, Vec<u8>)) {
                            if !pair.0.is_empty() { pair.0.truncate(1); }
                        }
                        pub fn other_nonempty(pair: &mut (Vec<u8>, Vec<u8>)) {
                            if !pair.0.is_empty() { pair.1.truncate(1); }
                        }
                        pub fn larger_constant(v: &mut Vec<u8>) {
                            if !v.is_empty() { v.truncate(2); }
                        }
                        pub fn empty_edge(v: &mut Vec<u8>) {
                            if v.is_empty() { v.truncate(1); }
                        }
                        pub fn replaced_after_nonempty(v: &mut Vec<u8>, new: Vec<u8>) {
                            if !v.is_empty() {
                                *v = new;
                                v.truncate(1);
                            }
                        }
                        pub fn same_after_return(pair: &mut (Vec<u8>, Vec<u8>), n: usize) {
                            if n > pair.0.capacity() { return; }
                            pair.0.truncate(n);
                        }
                        pub fn other_after_return(pair: &mut (Vec<u8>, Vec<u8>), n: usize) {
                            if n > pair.0.capacity() { return; }
                            pair.1.truncate(n);
                        }
                        pub fn projected_write(pair: &mut (Vec<u8>, Vec<u8>), n: usize, new: Vec<u8>) {
                            if n <= pair.0.capacity() {
                                pair.0 = new;
                                pair.0.truncate(n);
                            }
                        }
                        fn change(v: &mut Vec<u8>) { v.shrink_to_fit(); }
                        pub fn alias_call(v: &mut Vec<u8>, n: usize) {
                            if n <= v.capacity() {
                                change(v);
                                v.truncate(n);
                            }
                        }
                        pub fn changed_index(v: &mut Vec<u8>, mut n: usize, next: usize) {
                            if n <= v.capacity() {
                                n = next;
                                v.truncate(n);
                            }
                        }
                        pub fn branches_agree(v: &mut Vec<u8>, n: usize, left: bool) {
                            if left {
                                if n <= v.capacity() {} else { return; }
                            } else if n <= v.capacity() {} else { return; }
                            v.truncate(n);
                        }
                        pub fn branches_disagree(pair: &mut (Vec<u8>, Vec<u8>), n: usize, left: bool) {
                            let cap = if left { pair.0.capacity() } else { pair.1.capacity() };
                            if n <= cap { pair.0.truncate(n); }
                        }
                        struct Other;
                        impl Other {
                            fn capacity(&self) -> usize { 16 }
                            fn is_empty(&self) -> bool { false }
                        }
                        pub fn other_accessor(v: &mut Vec<u8>, n: usize) {
                            if n <= Other.capacity() { v.truncate(n); }
                        }
                        pub fn other_is_empty(v: &mut Vec<u8>) {
                            if !Other.is_empty() { v.truncate(1); }
                        }
                        pub fn same_slice(s: &[u8], n: usize) {
                            if n <= s.len() { let _ = s.split_at(n); }
                        }
                        pub fn other_slice(s: &[u8], other: &[u8], n: usize) {
                            if n <= s.len() { let _ = other.split_at(n); }
                        }
                        pub fn same_slice_constant(s: &[u8]) {
                            if s.len() >= 3 { let _ = s.split_at(2); }
                        }
                        pub fn other_slice_constant(s: &[u8], other: &[u8]) {
                            if s.len() >= 3 { let _ = other.split_at_checked(2); }
                        }
                        pub fn reassigned_slice<'a>(mut s: &'a [u8], other: &'a [u8], n: usize) {
                            if n <= s.len() {
                                s = other;
                                let _ = s.split_at(n);
                            }
                        }
                        pub fn same_str(s: &str, n: usize) {
                            if n <= s.len() { let _ = s.split_at_checked(n); }
                        }
                        pub fn other_str(s: &str, other: &str, n: usize) {
                            if n <= s.len() { let _ = other.split_at_checked(n); }
                        }
                        pub fn same_mutable_slice(s: &mut [u8], n: usize) {
                            if n <= s.len() { let _ = s.split_at_mut(n); }
                        }
                        fn replace_slice<'a>(s: &mut &'a [u8], other: &'a [u8]) { *s = other; }
                        pub fn stale_slice<'a>(mut s: &'a [u8], other: &'a [u8], n: usize) {
                            if n <= s.len() {
                                replace_slice(&mut s, other);
                                let _ = s.split_at(n);
                            }
                        }
                        impl Other { fn len(&self) -> usize { 16 } }
                        pub fn unrelated_len(s: &[u8], n: usize) {
                            if n <= Other.len() { let _ = s.split_at(n); }
                        }
                        pub fn implicit_vec(v: &Vec<u8>, n: usize) {
                            if n <= v.len() { let _ = v.split_at(n); }
                        }
                        pub fn implicit_vec_mut(v: &mut Vec<u8>, n: usize) {
                            if n <= v.len() { let _ = v.split_at_mut(n); }
                        }
                        pub fn implicit_other_vec(v: &Vec<u8>, other: &Vec<u8>, n: usize) {
                            if n <= v.len() { let _ = other.split_at_checked(n); }
                        }
                        pub fn implicit_string(s: &String, n: usize) {
                            if n <= s.len() { let _ = s.split_at_checked(n); }
                        }
                        fn view(s: &[u8]) -> &[u8] { s }
                        pub fn local_shared_slice(s: &[u8], n: usize) {
                            let local = view(s);
                            if n <= local.len() { let _ = local.split_at(n); }
                        }
                        fn mutable_view(s: &mut [u8]) -> &mut [u8] { s }
                        pub fn local_mutable_slice(s: &mut [u8], n: usize) {
                            let local = mutable_view(s);
                            if n <= local.len() { let _ = local.split_at_mut(n); }
                        }
                        pub fn reassigned_mutable_slice<'a>(s: &'a mut [u8], other: &'a mut [u8], n: usize) {
                            let mut local = mutable_view(s);
                            if n <= local.len() {
                                local = other;
                                let _ = local.split_at_mut(n);
                            }
                        }
                        fn vector_ref(v: &mut Vec<u8>) -> &mut Vec<u8> { v }
                        pub fn local_vec_ref(v: &mut Vec<u8>, n: usize) {
                            let local = vector_ref(v);
                            if n <= local.len() { let _ = local.split_at_mut(n); }
                        }
                        pub fn mutated_vec_ref(v: &mut Vec<u8>, n: usize) {
                            let local = vector_ref(v);
                            if n <= local.len() {
                                local.clear();
                                let _ = local.split_at_mut_checked(n);
                            }
                        }
                        pub fn after_identity(s: &[u8], n: usize, tag: u8) -> u8 {
                            if n <= s.len() {
                                let tag = std::convert::identity(tag);
                                let _ = s.split_at(n);
                                return tag;
                            }
                            0
                        }
                        fn identity(v: &mut Vec<u8>) { v.clear(); }
                        pub fn after_custom_identity(v: &mut Vec<u8>, n: usize) {
                            if n <= v.len() {
                                identity(v);
                                let _ = v.split_at_checked(n);
                            }
                        }
                        pub fn sibling_field_write(mut pair: (Vec<u8>, usize), n: usize) -> usize {
                            if n <= pair.0.len() {
                                pair.1 = n;
                                let _ = pair.0.split_at(n);
                            }
                            pair.1
                        }
                        pub fn receiver_field_write(mut pair: (Vec<u8>, usize), n: usize, new: Vec<u8>) {
                            if n <= pair.0.len() {
                                pair.0 = new;
                                let _ = pair.0.split_at_checked(n);
                            }
                        }
                        pub fn after_assert(s: &[u8], n: usize, value: u8) -> u8 {
                            if n <= s.len() {
                                let next = value + 1;
                                let _ = s.split_at(n);
                                return next;
                            }
                            0
                        }
                        pub struct Plain { pub marker: u8 }
                        pub fn after_trivial_drop(s: &[u8], n: usize, plain: Plain) {
                            if n <= s.len() {
                                std::mem::drop(plain);
                                let _ = s.split_at(n);
                            }
                        }
                        pub struct WithDrop;
                        impl Drop for WithDrop { fn drop(&mut self) {} }
                        pub fn after_destructor(s: &[u8], n: usize, value: WithDrop) {
                            if n <= s.len() {
                                { let _value = value; }
                                let _ = s.split_at(n);
                            }
                        }
                        fn update(slot: &mut usize, value: usize) { *slot = value; }
                        pub fn slice_after_call(s: &[u8], n: usize, slot: &mut usize) {
                            if n <= s.len() {
                                update(slot, n);
                                let _ = s.split_at(n);
                            }
                        }
                        pub fn str_after_write(s: &str, n: usize, slot: &mut usize) {
                            if n <= s.len() {
                                *slot = n;
                                let _ = s.split_at_checked(n);
                            }
                        }
                        pub fn index_changed_by_call(s: &[u8], mut n: usize, next: usize) {
                            if n <= s.len() {
                                update(&mut n, next);
                                let _ = s.split_at_checked(n);
                            }
                        }
                        pub fn index_changed_by_write(s: &[u8], mut n: usize, next: usize) {
                            if n <= s.len() {
                                let slot = &mut n;
                                *slot = next;
                                let _ = s.split_at_checked(n);
                            }
                        }
                        pub fn saved_len_after_call(s: &[u8], n: usize, slot: &mut usize) {
                            let saved = s.len();
                            update(slot, n);
                            if n <= saved { let _ = s.split_at(n); }
                        }
                        pub fn saved_len_changed_by_call(s: &[u8], n: usize, next: usize) {
                            let mut saved = s.len();
                            update(&mut saved, next);
                            if n <= saved { let _ = s.split_at_checked(n); }
                        }
                        pub fn str_reassigned_through_ref<'a>(mut s: &'a str, other: &'a str, n: usize) {
                            if n <= s.len() {
                                let slot = &mut s;
                                *slot = other;
                                let _ = s.split_at_checked(n);
                            }
                        }
                        pub fn string_changed_after_guard(s: &mut String, n: usize) {
                            if n <= s.len() {
                                s.clear();
                                let _ = s.split_at_checked(n);
                            }
                        }
                        pub fn strict_constant_at(s: &[u8]) {
                            if s.len() > 2 { let _ = s.split_at(3); }
                        }
                        pub fn strict_constant_inside(s: &[u8]) {
                            if s.len() > 2 { let _ = s.split_at(2); }
                        }
                        pub fn strict_constant_past(s: &[u8]) {
                            if s.len() > 2 { let _ = s.split_at_checked(4); }
                        }
                        use std::cell::{RefCell, UnsafeCell};
                        use std::ops::{Deref, Index, RangeFull};
                        pub struct Held<'a> { v: &'a mut Vec<u8> }
                        fn clear_held(held: Held) { held.v.clear(); }
                        pub struct Fake { full: Vec<u8>, part: Vec<u8> }
                        impl Fake {
                            fn len(&self) -> usize { self.full.len() }
                            fn as_slice(&self) -> &[u8] { &self.part }
                        }
                        impl Index<RangeFull> for Fake {
                            type Output = [u8];
                            fn index(&self, _: RangeFull) -> &[u8] { &self.part }
                        }
                        pub struct Lying { full: Vec<u8>, part: Vec<u8> }
                        impl Lying { fn len(&self) -> usize { self.full.len() } }
                        impl Deref for Lying {
                            type Target = Vec<u8>;
                            fn deref(&self) -> &Vec<u8> { &self.part }
                        }
                        trait Odd { fn as_slice(&self) -> &[u8]; }
                        impl Odd for Vec<u8> { fn as_slice(&self) -> &[u8] { &[] } }
                        pub fn view_as_slice(v: &Vec<u8>, n: usize) {
                            if n <= v.len() { let s = v.as_slice(); let _ = s.split_at(n); }
                        }
                        pub fn view_owned_vec(v: Vec<u8>, n: usize) {
                            if n <= v.len() { let s = v.as_slice(); let _ = s.split_at(n); }
                        }
                        pub fn view_before_guard(v: &Vec<u8>, n: usize) {
                            let s = v.as_slice(); if n <= v.len() { let _ = s.split_at(n); }
                        }
                        pub fn view_chained(v: &mut Vec<u8>, n: usize) {
                            if n <= v.len() { let _ = v.as_slice().split_at(n); }
                        }
                        pub fn view_copied(v: &Vec<u8>, n: usize) {
                            if n <= v.len() { let s = { let first = v.as_slice(); &*first }; let _ = s.split_at(n); }
                        }
                        pub fn view_full_range(v: &Vec<u8>, n: usize) {
                            if n <= v.len() { let s = &v[..]; let _ = s.split_at(n); }
                        }
                        pub fn view_deref(v: &Vec<u8>, n: usize) {
                            if n <= v.len() { let s: &[u8] = v; let _ = s.split_at(n); }
                        }
                        pub fn view_constant(v: &Vec<u8>) {
                            if v.len() >= 3 { let s = v.as_slice(); let _ = s.split_at(2); }
                        }
                        pub fn view_field(pair: &(Vec<u8>, Vec<u8>), n: usize) {
                            if n <= pair.0.len() { let s = pair.0.as_slice(); let _ = s.split_at(n); }
                        }
                        pub fn view_own_guard_after_call(v: &Vec<u8>, n: usize, slot: &mut usize) {
                            let s = v.as_slice(); if n <= s.len() { update(slot, n); let _ = s.split_at(n); }
                        }
                        pub fn view_paths_agree(v: &Vec<u8>, n: usize, left: bool) {
                            let s = if left { v.as_slice() } else { &v[..] }; if n <= v.len() { let _ = s.split_at(n); }
                        }
                        pub fn view_owner_cleared(v: &mut Vec<u8>, n: usize) {
                            if n <= v.len() { v.clear(); let s = v.as_slice(); let _ = s.split_at(n); }
                        }
                        pub fn view_owner_cleared_by_ref(v: &mut Vec<u8>, n: usize) {
                            if n <= v.len() { { let r = &mut *v; r.clear(); } let s = v.as_slice(); let _ = s.split_at(n); }
                        }
                        pub fn view_owner_cleared_by_call(v: &mut Vec<u8>, n: usize) {
                            if n <= v.len() { identity(v); let s = v.as_slice(); let _ = s.split_at(n); }
                        }
                        pub fn view_owner_cleared_by_aggregate(v: &mut Vec<u8>, n: usize) {
                            if n <= v.len() { clear_held(Held { v: &mut *v }); let s = v.as_slice(); let _ = s.split_at(n); }
                        }
                        pub fn view_range_owner_cleared(v: &mut Vec<u8>, n: usize) {
                            if n <= v.len() { v.clear(); let s = &v[..]; let _ = s.split_at(n); }
                        }
                        pub fn view_owner_replaced(v: &mut Vec<u8>, n: usize, new: Vec<u8>) {
                            if n <= v.len() { *v = new; let s = v.as_slice(); let _ = s.split_at(n); }
                        }
                        pub fn view_local_owner_replaced(mut v: Vec<u8>, n: usize, new: Vec<u8>) {
                            if n <= v.len() { v = new; let s = v.as_slice(); let _ = s.split_at(n); }
                        }
                        pub fn view_owner_changed_after_view(v: &Vec<u8>, p: *mut Vec<u8>, n: usize) {
                            let s = v.as_slice(); if n <= v.len() { unsafe { (*p).clear(); } let _ = s.split_at(n); }
                        }
                        pub fn view_stale_before_guard(v: &Vec<u8>, p: *mut Vec<u8>, n: usize) {
                            let s = v.as_slice(); unsafe { (*p).push(0); } if n <= v.len() { let _ = s.split_at(n); }
                        }
                        pub fn view_owner_ref_reassigned<'a>(mut v: &'a Vec<u8>, other: (&'a Vec<u8>, u8), n: usize) {
                            let s = v.as_slice(); v = other.0; if n <= v.len() { let _ = s.split_at(n); }
                        }
                        pub fn view_owner_ref_reassigned_after_guard<'a>(mut v: &'a Vec<u8>, other: (&'a Vec<u8>, u8), n: usize) {
                            if n <= v.len() { v = other.0; let s = v.as_slice(); let _ = s.split_at(n); }
                        }
                        pub fn view_reassigned<'a>(v: &'a Vec<u8>, other: (&'a [u8], u8), n: usize) {
                            let mut s = v.as_slice(); let _ = s.len(); s = other.0; if n <= v.len() { let _ = s.split_at(n); }
                        }
                        pub fn view_reassigned_by_ref<'a>(v: &'a Vec<u8>, other: &'a [u8], n: usize) {
                            let mut s = v.as_slice(); replace_slice(&mut s, other); if n <= v.len() { let _ = s.split_at(n); }
                        }
                        pub fn view_reassigned_to_param<'a>(v: &'a Vec<u8>, other: &'a [u8], n: usize) {
                            let mut s = v.as_slice(); let _ = s.len(); s = other; if n <= v.len() { let _ = s.split_at(n); }
                        }
                        pub fn view_reassigned_to_array<'a>(v: &'a Vec<u8>, other: &'a [u8; 4], n: usize) {
                            let mut s = v.as_slice(); let _ = s.len(); s = other; if n <= v.len() { let _ = s.split_at(n); }
                        }
                        pub fn view_owner_reassigned_in_branch<'a>(v: &'a Vec<u8>, u: &'a Vec<u8>, n: usize, left: bool) {
                            let mut t = v; let _ = t.as_slice(); if left { t = u; } if n <= t.len() { let _ = t.as_slice().split_at(n); }
                        }
                        pub fn view_of_replaced_owner<'a>(v: &'a Vec<u8>, u: &'a Vec<u8>, n: usize, left: bool) {
                            let mut t = v; let s = t.as_slice(); if left { t = u; } if n <= t.len() { let _ = s.split_at(n); }
                        }
                        pub fn view_index_changed(v: &Vec<u8>, mut n: usize, next: (usize, u8)) {
                            if n <= v.len() { n = next.0; let s = v.as_slice(); let _ = s.split_at(n); }
                        }
                        pub fn view_other_vec(v: &Vec<u8>, other: &Vec<u8>, n: usize) {
                            if n <= v.len() { let s = other.as_slice(); let _ = s.split_at(n); }
                        }
                        pub fn view_other_range(v: &Vec<u8>, other: &Vec<u8>, n: usize) {
                            if n <= v.len() { let s = &other[..]; let _ = s.split_at(n); }
                        }
                        pub fn view_other_field(pair: &(Vec<u8>, Vec<u8>), n: usize) {
                            if n <= pair.0.len() { let s = pair.1.as_slice(); let _ = s.split_at(n); }
                        }
                        pub fn view_partial_range(v: &Vec<u8>, n: usize) {
                            if n <= v.len() { let s = &v[1..]; let _ = s.split_at(n); }
                        }
                        pub fn view_one_path_guarded(v: &Vec<u8>, n: usize, left: bool) {
                            if left { if n > v.len() { return; } } let s = v.as_slice(); let _ = s.split_at(n);
                        }
                        pub fn view_one_path_linked(v: &Vec<u8>, other: &Vec<u8>, n: usize, left: bool) {
                            let s = if left { v.as_slice() } else { other.as_slice() }; if n <= v.len() { let _ = s.split_at(n); }
                        }
                        pub fn view_one_path_cleared(v: &mut Vec<u8>, n: usize, left: bool) {
                            if n <= v.len() { if left { v.clear(); } let s = v.as_slice(); let _ = s.split_at(n); }
                        }
                        pub fn view_custom_as_slice(v: &Fake, n: usize) {
                            if n <= v.len() { let s = v.as_slice(); let _ = s.split_at(n); }
                        }
                        pub fn view_custom_len(v: &Lying, n: usize) {
                            if n <= v.len() { let s = v.as_slice(); let _ = s.split_at(n); }
                        }
                        pub fn view_custom_deref(v: &Lying, n: usize) {
                            if n <= v.len() { let s: &[u8] = v; let _ = s.split_at(n); }
                        }
                        pub fn view_custom_index(v: &Fake, n: usize) {
                            if n <= v.len() { let s = &v[..]; let _ = s.split_at(n); }
                        }
                        pub fn view_trait_as_slice(v: &Vec<u8>, n: usize) {
                            if n <= v.len() { let s = Odd::as_slice(v); let _ = s.split_at(n); }
                        }
                        pub fn view_refcell(v: &RefCell<Vec<u8>>, n: usize) {
                            if n <= v.borrow().len() { let r = v.borrow(); let s = r.as_slice(); let _ = s.split_at(n); }
                        }
                        pub fn view_unsafe_cell(v: &UnsafeCell<Vec<u8>>, n: usize) {
                            unsafe { if n <= (*v.get()).len() { let s = (*v.get()).as_slice(); let _ = s.split_at(n); } }
                        }
                        pub fn view_raw_owner(v: *const Vec<u8>, n: usize) {
                            unsafe { if n <= (*v).len() { let s = (*v).as_slice(); let _ = s.split_at(n); } }
                        }
                    ".into(),
                };
            }

            fn after_analysis<'tcx>(&mut self, _: &Compiler, tcx: TyCtxt<'tcx>) -> Compilation {
                let [set_len] = crate::items::debug_resolve_path(tcx, "std::vec::Vec::set_len")[..]
                    else { panic!("resolve Vec::set_len") };
                for (name, expected) in [
                    ("direct", Outcome::Proven),
                    ("same_field", Outcome::Proven),
                    ("other_field", Outcome::Unknown),
                    ("same_length", Outcome::Proven),
                    ("other_length", Outcome::Unknown),
                    ("same_nonempty", Outcome::Proven),
                    ("other_nonempty", Outcome::Unknown),
                    ("larger_constant", Outcome::Unknown),
                    ("empty_edge", Outcome::Unknown),
                    ("replaced_after_nonempty", Outcome::Unknown),
                    ("same_after_return", Outcome::Proven),
                    ("other_after_return", Outcome::Unknown),
                    ("projected_write", Outcome::Unknown),
                    ("alias_call", Outcome::Unknown),
                    ("changed_index", Outcome::Unknown),
                    ("branches_agree", Outcome::Proven),
                    ("branches_disagree", Outcome::Unknown),
                    ("other_accessor", Outcome::Unknown),
                    ("other_is_empty", Outcome::Unknown),
                    ("same_slice", Outcome::Proven),
                    ("other_slice", Outcome::Unknown),
                    ("same_slice_constant", Outcome::Proven),
                    ("other_slice_constant", Outcome::Unknown),
                    ("reassigned_slice", Outcome::Unknown),
                    ("same_str", Outcome::Proven),
                    ("other_str", Outcome::Unknown),
                    ("same_mutable_slice", Outcome::Proven),
                    ("stale_slice", Outcome::Unknown),
                    ("unrelated_len", Outcome::Unknown),
                    ("implicit_vec", Outcome::Proven),
                    ("implicit_vec_mut", Outcome::Proven),
                    ("implicit_other_vec", Outcome::Unknown),
                    ("implicit_string", Outcome::Proven),
                    ("local_shared_slice", Outcome::Proven),
                    ("local_mutable_slice", Outcome::Proven),
                    ("reassigned_mutable_slice", Outcome::Unknown),
                    ("local_vec_ref", Outcome::Proven),
                    ("mutated_vec_ref", Outcome::Unknown),
                    ("after_identity", Outcome::Proven),
                    ("after_custom_identity", Outcome::Unknown),
                    ("sibling_field_write", Outcome::Proven),
                    ("receiver_field_write", Outcome::Unknown),
                    ("after_assert", Outcome::Proven),
                    ("after_trivial_drop", Outcome::Proven),
                    ("after_destructor", Outcome::Unknown),
                    ("slice_after_call", Outcome::Proven),
                    ("str_after_write", Outcome::Proven),
                    ("index_changed_by_call", Outcome::Unknown),
                    ("index_changed_by_write", Outcome::Unknown),
                    ("saved_len_after_call", Outcome::Proven),
                    ("saved_len_changed_by_call", Outcome::Unknown),
                    ("str_reassigned_through_ref", Outcome::Unknown),
                    ("string_changed_after_guard", Outcome::Unknown),
                    ("strict_constant_at", Outcome::Proven),
                    ("strict_constant_inside", Outcome::Proven),
                    ("strict_constant_past", Outcome::Unknown),
                    ("view_as_slice", Outcome::Proven),
                    ("view_owned_vec", Outcome::Proven),
                    ("view_before_guard", Outcome::Proven),
                    ("view_chained", Outcome::Proven),
                    ("view_copied", Outcome::Proven),
                    ("view_full_range", Outcome::Proven),
                    ("view_deref", Outcome::Proven),
                    ("view_constant", Outcome::Proven),
                    ("view_field", Outcome::Proven),
                    ("view_own_guard_after_call", Outcome::Proven),
                    ("view_paths_agree", Outcome::Proven),
                    ("view_owner_cleared", Outcome::Unknown),
                    ("view_owner_cleared_by_ref", Outcome::Unknown),
                    ("view_owner_cleared_by_call", Outcome::Unknown),
                    ("view_owner_cleared_by_aggregate", Outcome::Unknown),
                    ("view_range_owner_cleared", Outcome::Unknown),
                    ("view_owner_replaced", Outcome::Unknown),
                    ("view_local_owner_replaced", Outcome::Unknown),
                    ("view_owner_changed_after_view", Outcome::Unknown),
                    ("view_stale_before_guard", Outcome::Unknown),
                    ("view_owner_ref_reassigned", Outcome::Unknown),
                    ("view_owner_ref_reassigned_after_guard", Outcome::Unknown),
                    ("view_reassigned", Outcome::Unknown),
                    ("view_reassigned_by_ref", Outcome::Unknown),
                    ("view_reassigned_to_param", Outcome::Unknown),
                    ("view_reassigned_to_array", Outcome::Unknown),
                    ("view_owner_reassigned_in_branch", Outcome::Proven),
                    ("view_of_replaced_owner", Outcome::Unknown),
                    ("view_index_changed", Outcome::Unknown),
                    ("view_other_vec", Outcome::Unknown),
                    ("view_other_range", Outcome::Unknown),
                    ("view_other_field", Outcome::Unknown),
                    ("view_partial_range", Outcome::Unknown),
                    ("view_one_path_guarded", Outcome::Unknown),
                    ("view_one_path_linked", Outcome::Unknown),
                    ("view_one_path_cleared", Outcome::Unknown),
                    ("view_custom_as_slice", Outcome::Unknown),
                    ("view_custom_len", Outcome::Unknown),
                    ("view_custom_deref", Outcome::Unknown),
                    ("view_custom_index", Outcome::Unknown),
                    ("view_trait_as_slice", Outcome::Unknown),
                    ("view_refcell", Outcome::Unknown),
                    ("view_unsafe_cell", Outcome::Unknown),
                    ("view_raw_owner", Outcome::Unknown),
                ] {
                    let def = tcx.hir_body_owners()
                        .find(|&def| tcx.opt_item_name(def.to_def_id()).is_some_and(|item| item.as_str() == name))
                        .unwrap();
                    let body = tcx.optimized_mir(def.to_def_id());
                    let flow = crate::analysis::compute_flow(tcx, body, &Rc::default());
                    let mut probes = 0;
                    for (bb, block) in body.basic_blocks.iter_enumerated() {
                        let TerminatorKind::Call { func, args, .. } = &block.terminator.kind else { continue };
                        let Some((callee, generic_args)) = func.const_fn_def() else { continue };
                        let item = crate::items::item(tcx, callee);
                        let (callee, measure) = if item.is_method(crate::items::VEC, &["truncate"]) {
                            (set_len, Term::Capacity("self".into()))
                        } else if item.is_method(crate::items::SLICE, &["split_at", "split_at_mut", "split_at_checked", "split_at_mut_checked"])
                            || item.is_method(crate::items::STR, &["split_at_checked"])
                        {
                            (callee, Term::Len("self".into()))
                        } else {
                            continue;
                        };
                        let predicate = Pred::Cmp(Term::Param("n".into()), CmpOp::Le, measure);
                        let state = flow.state_before_terminator(tcx, body, bb).unwrap();
                        // The safe probe has the same receiver and index signature.
                        let call = Call {
                            tcx, body, state: &state, args, callee, generic_args,
                            params: HashMap::from([("self".into(), 0), ("n".into(), 1)]),
                        };
                        assert_eq!(call.eval(&predicate), expected, "{name}");
                        if matches!(name, "strict_constant_at" | "strict_constant_inside") {
                            let Pred::Cmp(index, _, measure) = &predicate else { unreachable!() };
                            let strict = Pred::Cmp(index.clone(), CmpOp::Lt, measure.clone());
                            let expected = if name == "strict_constant_at" { Outcome::Unknown } else { Outcome::Proven };
                            assert_eq!(call.eval(&strict), expected, "{name} with a strict requirement");
                        }
                        probes += 1;
                    }
                    assert_eq!(probes, 1, "{name}");
                }
                self.0 = true;
                Compilation::Stop
            }
        }

        let sysroot = std::process::Command::new("rustc").args(["--print", "sysroot"]).output().unwrap();
        assert!(sysroot.status.success());
        let sysroot = String::from_utf8(sysroot.stdout).unwrap();
        for mir_opt_level in [0, 1] {
            let args = [
                "rustc".to_owned(),
                format!("--sysroot={}", sysroot.trim()),
                "--crate-type=lib".into(),
                format!("-Zmir-opt-level={mir_opt_level}"),
                "capacity_proof.rs".into(),
            ];
            let mut callbacks = CheckCapacity(false);
            rustc_driver::compiler_entrypoint(&args, &mut callbacks);
            assert!(callbacks.0);
        }
    }

    #[test]
    fn int_ranges() {
        assert_eq!(int_range_of_name("u8", 64), Some((0, 255)));
        assert_eq!(int_range_of_name("i8", 64), Some((-128, 127)));
        assert_eq!(int_range_of_name("u128", 64), Some((0, i128::MAX)));
        assert_eq!(int_range_of_name("i128", 64), Some((i128::MIN, i128::MAX)));
        assert_eq!(int_range_of_name("u7", 64), None);
        assert_eq!(int_range_of_name("T", 64), None);
    }

    #[test]
    fn pointer_sized_ranges_follow_the_target() {
        // 32-bit target: u64 -> usize can overflow, usize -> u32 can't.
        assert_eq!(int_range_of_name("usize", 32), Some((0, i128::from(u32::MAX))));
        assert_eq!(int_range_of_name("isize", 32), Some((i128::from(i32::MIN), i128::from(i32::MAX))));
        assert_eq!(int_range_of_name("usize", 64), Some((0, i128::from(u64::MAX))));
        assert_eq!(int_range_of_name("isize", 16), Some((i128::from(i16::MIN), i128::from(i16::MAX))));
    }

    #[test]
    fn three_valued_connectives() {
        use Outcome::*;
        assert_eq!(Proven.and(Unknown), Unknown);
        assert_eq!(Unknown.and(Violated), Violated);
        assert_eq!(Proven.or(Violated), Proven);
        assert_eq!(Violated.or(Unknown), Unknown);
        assert_eq!(Violated.or(Violated), Violated);
    }
}
