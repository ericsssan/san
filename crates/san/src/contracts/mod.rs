//! Safety contracts: the preconditions of unsafe functions, written as data
//! and checked by one engine ([`ContractChecker`]) against the dataflow facts.
//!
//! A contract names a function (by `items` path, or by a naming convention),
//! the rule its findings carry, and a list of requirements. Each requirement
//! is a value predicate (see [`pred`]) over the function's parameters, plus
//! the message shown when san can't prove it at a call. The contracts for
//! std, core and alloc live in `crates/san/contracts/std.toml`, compiled into
//! the binary. The format is documented in the README ("Safety contracts").

pub mod eval;
pub mod pred;

pub use eval::ContractChecker;

use std::collections::HashMap;
use std::sync::OnceLock;

use rustc_hir::def_id::DefId;
use rustc_middle::ty::TyCtxt;
use serde::Deserialize;

use pred::Pred;

/// One requirement of a contract.
#[derive(Debug)]
pub struct Requirement {
    pub id: String,
    pub pred: Pred,
    /// The predicate as written in the contract file.
    pub src: String,
    /// Shown when the requirement can't be proven at a call.
    pub msg: String,
}

/// Matches any function with this name (and, with `unsafe_only`, only an
/// `unsafe fn`), whatever its path: `set_len` on hand-rolled Vec-likes.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Convention {
    pub name: String,
    #[serde(default)]
    pub unsafe_only: bool,
}

/// The contract of one function (or one family of functions that share it).
#[derive(Debug)]
pub struct Contract {
    /// `items` paths (`std::vec::Vec::set_len`, `<[T]>::split_at_unchecked`).
    pub paths: Vec<String>,
    pub convention: Option<Convention>,
    /// The function as shown in messages: "`{name}` — {msg}".
    pub name: String,
    /// Rule id of the findings.
    pub rule: String,
    /// Parameter names by position. Required with a `convention` (each
    /// matched function names its parameters its own way); otherwise taken
    /// from the function's signature.
    pub params: Option<Vec<String>>,
    pub requires: Vec<Requirement>,
    /// Preconditions san does not check and does not report on their own.
    /// They are appended to the message, and they keep the contract from
    /// counting as complete.
    pub unchecked: Vec<String>,
}

impl Contract {
    /// Proving every requirement proves the function's whole safety
    /// contract: no `audit` requirement and no `unchecked` precondition.
    /// Such a contract silences the `unsafe_fn_call` backstop at the calls
    /// it examines (see `Checker::proves_whole_contract`).
    pub fn complete(&self) -> bool {
        self.unchecked.is_empty() && self.requires.iter().all(|r| !r.pred.has_audit())
    }

    /// Parameter names the requirements mention.
    fn mentioned_params(&self) -> Vec<String> {
        let mut out = Vec::new();
        for r in &self.requires {
            r.pred.params(&mut out);
        }
        out.sort();
        out.dedup();
        out
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFile {
    #[serde(rename = "fn", default)]
    fns: Vec<RawFn>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFn {
    #[serde(default)]
    paths: Vec<String>,
    convention: Option<Convention>,
    name: String,
    rule: String,
    params: Option<Vec<String>>,
    requires: Vec<RawReq>,
    #[serde(default)]
    unchecked: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawReq {
    id: String,
    pred: String,
    msg: String,
}

/// Parse a contract file. `file` names it in error messages.
pub fn parse_file(src: &str, file: &str) -> Result<Vec<Contract>, String> {
    let raw: RawFile = toml::from_str(src).map_err(|e| format!("{file}: {e}"))?;
    let mut out = Vec::new();
    for f in raw.fns {
        let ctx = format!("{file}: contract `{}`", f.name);
        if f.paths.is_empty() && f.convention.is_none() {
            return Err(format!("{ctx}: needs `paths` or a `convention`"));
        }
        if f.convention.is_some() && f.params.is_none() {
            return Err(format!("{ctx}: a `convention` needs `params`"));
        }
        if f.requires.is_empty() {
            return Err(format!("{ctx}: no requirements"));
        }
        if !f.rule.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_') {
            return Err(format!("{ctx}: rule `{}` must be snake_case", f.rule));
        }
        let mut requires = Vec::new();
        for r in f.requires {
            if requires.iter().any(|q: &Requirement| q.id == r.id) {
                return Err(format!("{ctx}: duplicate requirement id `{}`", r.id));
            }
            let pred = pred::parse(&r.pred)
                .map_err(|e| format!("{ctx}: requirement `{}`: `{}`: {e}", r.id, r.pred))?;
            requires.push(Requirement { id: r.id, pred, src: r.pred, msg: r.msg });
        }
        let c = Contract {
            paths: f.paths,
            convention: f.convention,
            name: f.name,
            rule: f.rule,
            params: f.params,
            requires,
            unchecked: f.unchecked,
        };
        if let Some(params) = &c.params {
            for p in c.mentioned_params() {
                if !params.contains(&p) {
                    return Err(format!("{ctx}: requirement names `{p}`, not in `params`"));
                }
            }
        }
        out.push(c);
    }
    Ok(out)
}

/// The built-in contracts for std, core and alloc.
pub fn std_contracts() -> &'static [Contract] {
    static STD: OnceLock<Vec<Contract>> = OnceLock::new();
    STD.get_or_init(|| {
        parse_file(include_str!("../../contracts/std.toml"), "contracts/std.toml")
            .unwrap_or_else(|e| panic!("san: {e}"))
    })
}

/// Contracts indexed by the function name they can match (the last path
/// segment, or the convention's name).
pub struct ContractSet {
    contracts: &'static [Contract],
    by_name: HashMap<&'static str, Vec<usize>>,
}

impl ContractSet {
    pub fn new(contracts: &'static [Contract]) -> Self {
        let mut by_name: HashMap<&'static str, Vec<usize>> = HashMap::new();
        for (i, c) in contracts.iter().enumerate() {
            let mut names: Vec<&'static str> =
                c.paths.iter().filter_map(|p| p.rsplit("::").next()).collect();
            if let Some(conv) = &c.convention {
                names.push(conv.name.as_str());
            }
            names.sort();
            names.dedup();
            for n in names {
                by_name.entry(n).or_default().push(i);
            }
        }
        ContractSet { contracts, by_name }
    }

    pub fn std() -> &'static ContractSet {
        static SET: OnceLock<ContractSet> = OnceLock::new();
        SET.get_or_init(|| ContractSet::new(std_contracts()))
    }

    /// The contracts that apply to a call of `callee`.
    pub fn lookup<'s, 'tcx: 's>(
        &'s self,
        tcx: TyCtxt<'tcx>,
        callee: DefId,
    ) -> impl Iterator<Item = &'static Contract> + 's {
        let name = tcx.opt_item_name(callee);
        let idxs = name.and_then(|n| self.by_name.get(n.as_str())).map(|v| v.as_slice()).unwrap_or(&[]);
        let item = crate::items::item(tcx, callee);
        let contracts = self.contracts;
        idxs.iter().map(move |&i| &contracts[i]).filter(move |c| {
            let by_path = c.paths.iter().any(|p| item.is_or_impl(p));
            let by_convention = c.convention.as_ref().is_some_and(|conv| {
                item.name_is(&conv.name)
                    && (!conv.unsafe_only || tcx.fn_sig(callee).skip_binder().safety().is_unsafe())
            });
            by_path || by_convention
        })
    }

    /// Debug builds: every path names an item of this toolchain, every
    /// parameter a requirement mentions is a parameter of that item, and
    /// every `Type::MIN`/`MAX` names an integer type or a generic parameter.
    /// Panics otherwise, like `items::resolve` does for a checker's path, so
    /// a stale contract fails the fixture suite. Runs once per process.
    pub fn debug_validate(&self, tcx: TyCtxt<'_>) {
        if !cfg!(debug_assertions) {
            return;
        }
        thread_local!(static DONE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) });
        if DONE.with(|d| d.replace(true)) {
            return;
        }
        for c in self.contracts {
            let mentioned = c.mentioned_params();
            let mut types = Vec::new();
            for r in &c.requires {
                r.pred.types(&mut types);
            }
            for path in &c.paths {
                for def_id in crate::items::debug_resolve_path(tcx, path) {
                    let names = param_names(tcx, def_id, c);
                    for p in &mentioned {
                        assert!(
                            names.contains(p),
                            "san: contract `{}`: `{path}` has no parameter `{p}` (has {names:?})",
                            c.name
                        );
                    }
                    for t in &types {
                        assert!(
                            eval::int_range_of_name(t, eval::pointer_bits(tcx)).is_some() || generic_index(tcx, def_id, t).is_some(),
                            "san: contract `{}`: `{t}` is neither an integer type nor a generic parameter of `{path}`",
                            c.name
                        );
                    }
                }
            }
        }
    }
}

/// Parameter names of `def_id` by position: the contract's `params`, or the
/// signature's.
pub fn param_names(tcx: TyCtxt<'_>, def_id: DefId, c: &Contract) -> Vec<String> {
    if let Some(p) = &c.params {
        return p.clone();
    }
    tcx.fn_arg_idents(def_id)
        .iter()
        .map(|id| id.map(|i| i.name.to_string()).unwrap_or_default())
        .collect()
}

/// Index of the generic parameter named `name` of `def_id` (its own or its
/// parent's, e.g. a trait's `Self`), as used in the call's generic args.
pub fn generic_index(tcx: TyCtxt<'_>, def_id: DefId, name: &str) -> Option<usize> {
    let generics = tcx.generics_of(def_id);
    (0..generics.count()).find(|&i| generics.param_at(i, tcx).name.as_str() == name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn std_contract_registrations_match_toolchain() {
        use rustc_driver::{Callbacks, Compilation};
        use rustc_interface::interface::Compiler;

        struct CheckRegistrations(bool);

        impl Callbacks for CheckRegistrations {
            fn after_analysis<'tcx>(
                &mut self,
                _compiler: &Compiler,
                tcx: TyCtxt<'tcx>,
            ) -> Compilation {
                let set = ContractSet::std();
                for contract in std_contracts() {
                    let mentioned = contract.mentioned_params();
                    for path in &contract.paths {
                        let defs = crate::items::debug_resolve(tcx, path);
                        assert!(
                            !defs.is_empty(),
                            "contract `{}`: `{path}` did not resolve",
                            contract.name
                        );
                        for def in defs {
                            assert!(
                                crate::items::item(tcx, def).is_or_impl(path)
                                    && set.lookup(tcx, def).any(|c| std::ptr::eq(c, contract)),
                                "contract `{}`: `{path}` did not match its resolved item",
                                contract.name
                            );
                            let params = param_names(tcx, def, contract);
                            for name in &mentioned {
                                assert!(
                                    params.contains(name),
                                    "contract `{}`: `{path}` has no parameter `{name}` (has {params:?})",
                                    contract.name
                                );
                            }
                        }
                    }
                }
                self.0 = true;
                Compilation::Stop
            }
        }

        let sysroot = std::process::Command::new("rustc")
            .arg("--print=sysroot")
            .output()
            .expect("query pinned rustc sysroot");
        assert!(sysroot.status.success(), "rustc --print=sysroot failed");
        let sysroot = String::from_utf8(sysroot.stdout).expect("rustc sysroot is UTF-8");
        let args = [
            "rustc".to_owned(),
            format!("--sysroot={}", sysroot.trim()),
            concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/hello/src/main.rs").to_owned(),
        ];
        let mut callbacks = CheckRegistrations(false);
        rustc_driver::compiler_entrypoint(&args, &mut callbacks);
        assert!(callbacks.0, "rustc did not run contract registration checks");
    }

    #[test]
    fn std_toml_parses() {
        let cs = std_contracts();
        assert!(cs.iter().any(|c| c.rule == "vec_set_len"));
        for c in cs {
            assert!(!c.name.is_empty());
        }
    }

    #[test]
    fn rejects_bad_contracts() {
        let bad = [
            // no paths or convention
            "[[fn]]\nname='f'\nrule='r'\nrequires=[{id='a', pred='x != 0', msg='m'}]",
            // convention without params
            "[[fn]]\nname='f'\nrule='r'\nconvention={name='f'}\nrequires=[{id='a', pred='x != 0', msg='m'}]",
            // predicate names a parameter not in params
            "[[fn]]\nname='f'\nrule='r'\nparams=['y']\npaths=['a::f']\nrequires=[{id='a', pred='x != 0', msg='m'}]",
            // unparsable predicate
            "[[fn]]\nname='f'\nrule='r'\npaths=['a::f']\nrequires=[{id='a', pred='x == 0', msg='m'}]",
            // duplicate id
            "[[fn]]\nname='f'\nrule='r'\npaths=['a::f']\nrequires=[{id='a', pred='x != 0', msg='m'}, {id='a', pred='audit', msg='m'}]",
            // unknown field
            "[[fn]]\nname='f'\nrule='r'\npaths=['a::f']\nseverity='error'\nrequires=[{id='a', pred='x != 0', msg='m'}]",
            // rule id that is not snake_case
            "[[fn]]\nname='f'\nrule='Bad-Rule'\npaths=['a::f']\nrequires=[{id='a', pred='x != 0', msg='m'}]",
        ];
        for src in bad {
            assert!(parse_file(src, "t.toml").is_err(), "should reject:\n{src}");
        }
    }

    #[test]
    fn completeness() {
        let src = "[[fn]]\nname='f'\nrule='r'\npaths=['a::f']\nrequires=[{id='a', pred='x != 0', msg='m'}]\n\
                   [[fn]]\nname='g'\nrule='r'\npaths=['a::g']\nrequires=[{id='a', pred='x != 0', msg='m'}, {id='b', pred='audit', msg='m'}]\n\
                   [[fn]]\nname='h'\nrule='r'\npaths=['a::h']\nrequires=[{id='a', pred='x != 0', msg='m'}]\nunchecked=['n']";
        let cs = parse_file(src, "t.toml").unwrap();
        assert_eq!(cs.iter().map(Contract::complete).collect::<Vec<_>>(), [true, false, false]);
    }
}
