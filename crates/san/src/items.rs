//! Exact identification of functions, methods, traits and types.
//!
//! Checkers must not recognise an API by searching the *printed* path of a
//! callee (`tcx.def_path_str(..)`) for a substring: `path.contains("Box")` also
//! matches a user type `Mailbox`, `ends_with("::from_raw")` matches any user fn
//! named `from_raw`, and `contains("rc::")` matches a user module named `rc`.
//!
//! Instead a checker names the item it means by its public path and asks
//! whether the `DefId` the compiler resolved a call (or type) to *is* that
//! item:
//!
//! ```ignore
//! let callee = Item::new(tcx, def_id);
//! if callee.is("std::boxed::Box::from_raw") { .. }
//! if callee.is_method("std::ptr::NonNull", &["as_ref", "as_mut"]) { .. }
//! if callee.is("<*const T>::add") || callee.is("<*mut T>::add") { .. }
//! ```
//!
//! A path is resolved to `DefId`s once (and cached) by walking the module tree
//! of the named crate through `module_children`, so re-exports are followed:
//! `std::sync::Weak` resolves to the item defined at `alloc::rcs::arc::Weak`.
//! A path whose last segment follows a type or trait names an associated item:
//! an inherent method of that type (`std::boxed::Box::from_raw`), or a trait
//! method (`std::ops::Deref::deref` — MIR calls name the trait item).
//!
//! * `std::..` means the item in `std`, `alloc` or `core`, so the same pattern
//!   works in `no_std` crates.
//! * Inherent methods of primitive types are written the way rustc prints the
//!   self type: `<*const T>::add`, `<*mut T>::add`, `<[T]>::get_unchecked`,
//!   `<str>::get_unchecked`, `<u32>::unchecked_add`, `<f64>::to_int_unchecked`,
//!   `<[T; N]>::as_slice`, and `<dyn std::any::Any>::downcast_unchecked_ref`.
//! * Third-party crates are named by crate (`smallvec::SmallVec::..`), and
//!   resolve both in dependents and while san analyses that crate itself. If
//!   the crate is not part of the build the path resolves to nothing and never
//!   matches. A crate name matches *every* loaded crate of that name,
//!   including std's private copies of `hashbrown`, `libc` and others, so
//!   `hashbrown::HashMap` also names std's internal copy (harmless: user code
//!   cannot call into it directly, and std's own bodies are not analysed).
//!
//! In debug builds a `std::` path that resolves to nothing panics (when `std`
//! is linked; a `no_std` crate cannot reach std-only items), so a typo or an
//! item that moved in a nightly bump fails the fixture suite instead of
//! silently disabling a checker. Prefix a path with `?` when it may legitimately
//! be absent (target-specific or not yet in this toolchain).
//!
//! A few APIs are genuinely conventions rather than items — e.g. "any method
//! named `len`" — and use [`Item::name_is`], which compares the resolved item's
//! own name exactly (never a substring of a printed path).

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use rustc_hir::def::DefKind;
use rustc_hir::def_id::{CrateNum, DefId, LOCAL_CRATE};
use rustc_middle::ty::{self, Ty, TyCtxt};
use rustc_span::Symbol;

/// Root crates tried for a `std::` path.
const STD_FAMILY: &[&str] = &["std", "alloc", "core"];

thread_local! {
    static RESOLVED: RefCell<HashMap<String, Rc<[DefId]>>> = RefCell::new(HashMap::new());
    /// Debug builds: primitive-owner patterns already checked to exist.
    static PRIM_CHECKED: RefCell<std::collections::HashSet<String>> = Default::default();
}

/// A resolved item (usually a call's callee), queried by path.
#[derive(Clone, Copy)]
pub struct Item<'tcx> {
    tcx: TyCtxt<'tcx>,
    def_id: DefId,
}

impl<'tcx> Item<'tcx> {
    pub fn new(tcx: TyCtxt<'tcx>, def_id: DefId) -> Self {
        Item { tcx, def_id }
    }

    pub fn def_id(&self) -> DefId {
        self.def_id
    }

    /// The item is the one named by `path` (see the module docs).
    pub fn is(&self, path: &str) -> bool {
        let Some((owner, name)) = split_last(path) else {
            return false;
        };
        if !self.name_is(name) {
            return false;
        }
        if owner.trim_start_matches('?').starts_with('<') {
            debug_check_prim(self.tcx, owner, &[name]);
            return self.owner_is(owner);
        }
        resolve(self.tcx, path).contains(&self.def_id)
    }

    pub fn is_any(&self, paths: &[&str]) -> bool {
        paths.iter().any(|p| self.is(p))
    }

    /// Like [`Item::is`] for a trait method, but also true for the methods
    /// that implement it. The dataflow resolves calls with a known receiver
    /// type to the impl item (`<File as FromRawFd>::from_raw_fd`), while MIR
    /// and generic calls name the trait item.
    pub fn is_or_impl(&self, path: &str) -> bool {
        self.is(path) || self.trait_item().is_some_and(|t| def_is(self.tcx, t, path))
    }

    pub fn is_any_or_impl(&self, paths: &[&str]) -> bool {
        paths.iter().any(|p| self.is_or_impl(p))
    }

    /// For an item of an `impl Trait for X` block, the trait item it implements.
    fn trait_item(&self) -> Option<DefId> {
        self.tcx.trait_item_of(self.def_id)
    }

    /// `owner::name` for some `name` in `names` — e.g. a set of methods of
    /// one type: `is_method("std::boxed::Box", &["from_raw", "from_raw_in"])`.
    pub fn is_method(&self, owner: &str, names: &[&str]) -> bool {
        if is_prim(owner) {
            debug_check_prim(self.tcx, owner, names);
        }
        self.name_in(names) && self.owner_is(owner)
    }

    /// `owner::name` for some `owner` in `owners`.
    pub fn is_method_of_any(&self, owners: &[&str], name: &str) -> bool {
        if owners.iter().all(|o| is_prim(o)) {
            for o in owners {
                debug_check_prim(self.tcx, o, &[name]);
            }
        }
        self.name_is(name) && self.owner_in(owners)
    }

    /// The item's own name, if it has one.
    pub fn name(&self) -> Option<Symbol> {
        self.tcx.opt_item_name(self.def_id)
    }

    /// The item's own name is exactly `name`. Used for conventions that apply
    /// to any type (e.g. a `len` method); never matches a substring.
    pub fn name_is(&self, name: &str) -> bool {
        self.name().is_some_and(|n| n.as_str() == name)
    }

    pub fn name_in(&self, names: &[&str]) -> bool {
        self.name().is_some_and(|n| names.contains(&n.as_str()))
    }

    /// The item belongs to `owner`: it is an associated item of an inherent
    /// impl of the type `owner` (an ADT path, or a primitive like `<*mut T>`),
    /// an item of the trait `owner` or of an `impl owner for ..` block, or an
    /// item defined directly in the module `owner`.
    ///
    /// Types and traits compare by identity, so any path that resolves to the
    /// type works (`std::sync::Arc` names `alloc::sync::Arc`). A *module*
    /// owner compares against the module the item is **defined** in, not a
    /// module that re-exports it: `owner_is("std::ptr")` is false for an item
    /// defined in `core::intrinsics` and re-exported from `std::ptr`. Use
    /// [`Item::is`] with the public path for re-exported free functions.
    pub fn owner_is(&self, owner: &str) -> bool {
        let tcx = self.tcx;
        let Some(parent) = tcx.opt_parent(self.def_id) else { return false };
        match tcx.def_kind(parent) {
            DefKind::Impl { of_trait: false } => {
                let self_ty = tcx.type_of(parent).instantiate_identity().skip_norm_wip();
                ty_matches(tcx, self_ty, owner)
            }
            DefKind::Impl { of_trait: true } => {
                let trait_id = tcx.impl_trait_ref(parent).skip_binder().def_id;
                !is_prim(owner) && resolve(tcx, owner).contains(&trait_id)
            }
            DefKind::ForeignMod => {
                !is_prim(owner)
                    && tcx.opt_parent(parent).is_some_and(|m| resolve(tcx, owner).contains(&m))
            }
            _ => !is_prim(owner) && resolve(tcx, owner).contains(&parent),
        }
    }

    pub fn owner_in(&self, owners: &[&str]) -> bool {
        owners.iter().any(|o| self.owner_is(o))
    }

    /// The item is defined in crate `krate` (`std` means std/alloc/core).
    /// Combined with [`Item::name_is`] for crates whose module layout depends
    /// on the target (`libc`, `nix`, `rustix`).
    pub fn crate_is(&self, krate: &str) -> bool {
        crate_matches(self.tcx, self.def_id.krate, krate)
    }

    pub fn crate_in(&self, krates: &[&str]) -> bool {
        krates.iter().any(|k| self.crate_is(k))
    }

    /// A foreign (`extern` block) function named exactly `name`, e.g. the
    /// allocator shims `__rust_alloc` / `__rust_dealloc`.
    pub fn is_extern_fn(&self, name: &str) -> bool {
        self.tcx.is_foreign_item(self.def_id) && self.name_is(name)
    }

    /// The names along the item's definition path (not its re-export path),
    /// without the crate: `core::core_arch::x86::sse2::_mm_add_epi8` gives
    /// `["core_arch", "x86", "sse2", "_mm_add_epi8"]`. For structural checks
    /// on a module tree, compared segment by segment.
    pub fn def_path_segments(&self) -> Vec<String> {
        self.tcx
            .def_path(self.def_id)
            .data
            .iter()
            .filter_map(|d| d.data.get_opt_name().map(|s| s.to_string()))
            .collect()
    }

    /// Owner is `*const T` or `*mut T`.
    pub fn on_raw_ptr(&self) -> bool {
        self.owner_in(&[RAW_CONST, RAW_MUT])
    }

    /// Owner is `*const T`, `*mut T` or `NonNull<T>`.
    pub fn on_ptr_like(&self) -> bool {
        self.owner_in(&[RAW_CONST, RAW_MUT, NON_NULL])
    }
}

/// Prints the path rustc shows for the item (for messages only — never match
/// on it).
impl std::fmt::Display for Item<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.tcx.def_path_str(self.def_id))
    }
}

/// Shorthand for [`Item::new`].
pub fn item<'tcx>(tcx: TyCtxt<'tcx>, def_id: DefId) -> Item<'tcx> {
    Item::new(tcx, def_id)
}

pub const RAW_CONST: &str = "<*const T>";
pub const RAW_MUT: &str = "<*mut T>";
pub const SLICE: &str = "<[T]>";
pub const STR: &str = "<str>";
pub const NON_NULL: &str = "std::ptr::NonNull";
pub const BOX: &str = "std::boxed::Box";
pub const RC: &str = "std::rc::Rc";
pub const RC_WEAK: &str = "std::rc::Weak";
pub const ARC: &str = "std::sync::Arc";
pub const ARC_WEAK: &str = "std::sync::Weak";
pub const VEC: &str = "std::vec::Vec";
pub const STRING: &str = "std::string::String";
pub const CSTRING: &str = "std::ffi::CString";
pub const CSTR: &str = "std::ffi::CStr";
pub const THREAD: &str = "std::thread::Thread";
pub const MAYBE_UNINIT: &str = "std::mem::MaybeUninit";
pub const MANUALLY_DROP: &str = "std::mem::ManuallyDrop";

/// Integer primitives, as owners of their inherent methods.
pub const INT_OWNERS: &[&str] = &[
    "<i8>", "<i16>", "<i32>", "<i64>", "<i128>", "<isize>", "<u8>", "<u16>", "<u32>", "<u64>",
    "<u128>", "<usize>",
];
/// Float primitives, as owners of their inherent methods.
pub const FLOAT_OWNERS: &[&str] = &["<f16>", "<f32>", "<f64>", "<f128>"];

/// The type is the ADT (or the primitive, e.g. `<[T]>`) named by `path`.
pub fn ty_is<'tcx>(tcx: TyCtxt<'tcx>, ty: Ty<'tcx>, path: &str) -> bool {
    ty_matches(tcx, ty, path)
}

/// The type is one of the types named in `paths`.
pub fn ty_is_any<'tcx>(tcx: TyCtxt<'tcx>, ty: Ty<'tcx>, paths: &[&str]) -> bool {
    paths.iter().any(|p| ty_matches(tcx, ty, p))
}

/// `def_id` is the item named by `path`.
pub fn def_is(tcx: TyCtxt<'_>, def_id: DefId, path: &str) -> bool {
    resolve(tcx, path).contains(&def_id)
}

/// `def_id` is one of the items named in `paths`.
pub fn def_is_any(tcx: TyCtxt<'_>, def_id: DefId, paths: &[&str]) -> bool {
    paths.iter().any(|p| def_is(tcx, def_id, p))
}

/// A path written as a primitive type (`<*const T>`, `<[T]>`, `<dyn ..>`).
fn is_prim(path: &str) -> bool {
    path.trim_start_matches('?').starts_with('<')
}

/// `def_id` is defined in crate `krate` (`std` means std/alloc/core).
pub fn def_in_crate(tcx: TyCtxt<'_>, def_id: DefId, krate: &str) -> bool {
    crate_matches(tcx, def_id.krate, krate)
}

pub(crate) fn ty_matches<'tcx>(tcx: TyCtxt<'tcx>, ty: Ty<'tcx>, path: &str) -> bool {
    if !is_prim(path) {
        return match ty.kind() {
            ty::Adt(adt, _) => resolve(tcx, path).contains(&adt.did()),
            ty::Foreign(did) => resolve(tcx, path).contains(did),
            _ => false,
        };
    }
    let path = path.trim_start_matches('?');
    if let Some(inner) = path.strip_prefix("<dyn ").and_then(|p| p.strip_suffix('>')) {
        return match ty.kind() {
            ty::Dynamic(preds, ..) => {
                preds.principal_def_id().is_some_and(|d| resolve(tcx, inner).contains(&d))
            }
            _ => false,
        };
    }
    // `<[X]>`: a slice of `X` (`<[std::mem::MaybeUninit]>`).
    if let Some(elem) = path.strip_prefix("<[").and_then(|p| p.strip_suffix("]>")) {
        if elem != "T" && !elem.contains(';') {
            return match ty.kind() {
                ty::Slice(e) => ty_matches(tcx, *e, elem),
                _ => false,
            };
        }
    }
    {
        return match (path, ty.kind()) {
            (RAW_CONST, ty::RawPtr(_, ty::Mutability::Not)) => true,
            (RAW_MUT, ty::RawPtr(_, ty::Mutability::Mut)) => true,
            (SLICE, ty::Slice(_)) => true,
            (STR, ty::Str) => true,
            ("<[T; N]>", ty::Array(..)) => true,
            (_, ty::Bool | ty::Char | ty::Int(_) | ty::Uint(_) | ty::Float(_)) => {
                path.len() > 2 && path[1..path.len() - 1] == ty.to_string()
            }
            _ => false,
        };
    }
}

fn crate_matches(tcx: TyCtxt<'_>, cnum: CrateNum, krate: &str) -> bool {
    let name = tcx.crate_name(cnum);
    if krate == "std" { STD_FAMILY.contains(&name.as_str()) } else { name.as_str() == krate }
}

/// Split `a::b::c` into (`a::b`, `c`), treating a trailing `<..>` as one
/// segment.
fn split_last(path: &str) -> Option<(&str, &str)> {
    let idx = path.rfind("::")?;
    let (owner, name) = (&path[..idx], &path[idx + 2..]);
    if name.contains('>') { None } else { Some((owner, name)) }
}

/// All `DefId`s the public path `path` names (cached). A leading `?` marks a
/// path that may legitimately resolve to nothing.
pub fn resolve(tcx: TyCtxt<'_>, path: &str) -> Rc<[DefId]> {
    let (optional, path) = match path.strip_prefix('?') {
        Some(p) => (true, p),
        None => (false, path),
    };
    let found = match RESOLVED.with(|c| c.borrow().get(path).cloned()) {
        Some(hit) => hit,
        None => {
            let found: Rc<[DefId]> = resolve_uncached(tcx, path).into();
            RESOLVED.with(|c| c.borrow_mut().insert(path.to_string(), Rc::clone(&found)));
            found
        }
    };
    // Debug builds catch typos in std paths. Only when `std` itself is loaded:
    // a `#![no_std]` crate links just core (and maybe alloc), so std-only items
    // legitimately resolve to nothing there.
    if cfg!(debug_assertions)
        && !optional
        && found.is_empty()
        && path.starts_with("std::")
        && std_linked(tcx)
    {
        panic!("san::items: `{path}` does not name any item in std/alloc/core");
    }
    found
}

fn resolve_uncached(tcx: TyCtxt<'_>, path: &str) -> Vec<DefId> {
    let mut segs = path.split("::");
    let Some(krate) = segs.next() else { return Vec::new() };
    let rest: Vec<&str> = segs.collect();
    let mut cur: Vec<DefId> = tcx
        .crates(())
        .iter()
        .copied()
        .chain(std::iter::once(LOCAL_CRATE))
        .filter(|&c| crate_matches(tcx, c, krate))
        .map(|c| c.as_def_id())
        .collect();
    for seg in rest {
        let mut next = Vec::new();
        for did in cur {
            children_named(tcx, did, seg, &mut next);
        }
        let mut seen = std::collections::HashSet::new();
        next.retain(|d| seen.insert(*d));
        cur = next;
    }
    cur
}

fn children_named(tcx: TyCtxt<'_>, did: DefId, name: &str, out: &mut Vec<DefId>) {
    match tcx.def_kind(did) {
        DefKind::Mod | DefKind::Enum => {
            // When san analyzes the crate a pattern names (e.g. `tokio::io::ReadBuf`
            // while checking tokio), walk its resolver output, public names only,
            // which is what dependents see.
            let children = match did.as_local() {
                Some(local) => tcx.module_children_local(local),
                None => tcx.module_children(did),
            };
            for child in children {
                if did.is_local() && !child.vis.is_public() {
                    continue;
                }
                if child.ident.name.as_str() == name {
                    if let Some(d) = child.res.opt_def_id() {
                        out.push(alias_target(tcx, d));
                    }
                }
            }
            if tcx.def_kind(did) == DefKind::Enum {
                inherent_items_named(tcx, did, name, out);
            }
        }
        DefKind::Trait => {
            for &a in tcx.associated_item_def_ids(did) {
                if tcx.opt_item_name(a).is_some_and(|n| n.as_str() == name) {
                    out.push(a);
                }
            }
        }
        DefKind::Struct | DefKind::Union | DefKind::ForeignTy => {
            inherent_items_named(tcx, did, name, out);
        }
        _ => {}
    }
}

/// A type alias (`parking_lot::Mutex<T> = lock_api::Mutex<RawMutex, T>`)
/// stands for its ADT.
fn alias_target(tcx: TyCtxt<'_>, did: DefId) -> DefId {
    if tcx.def_kind(did) == DefKind::TyAlias {
        if let ty::Adt(adt, _) = tcx.type_of(did).instantiate_identity().skip_norm_wip().kind() {
            return adt.did();
        }
    }
    did
}

fn inherent_items_named(tcx: TyCtxt<'_>, adt: DefId, name: &str, out: &mut Vec<DefId>) {
    let simp = ty::fast_reject::SimplifiedType::Adt(adt);
    let impls = tcx.inherent_impls(adt).iter().chain(tcx.incoherent_impls(simp).iter());
    for &imp in impls {
        for &a in tcx.associated_item_def_ids(imp) {
            if tcx.opt_item_name(a).is_some_and(|n| n.as_str() == name) {
                out.push(a);
            }
        }
    }
}

/// Debug aid (`SAN_DEBUG_PATHS=1`): the defining crate, owner and name of an
/// item, to help write a pattern for it.
pub fn describe(tcx: TyCtxt<'_>, def_id: DefId) -> String {
    let krate = tcx.crate_name(def_id.krate);
    let name = tcx.opt_item_name(def_id).map(|s| s.to_string()).unwrap_or_default();
    let owner = match tcx.opt_parent(def_id) {
        Some(p) => match tcx.def_kind(p) {
            DefKind::Impl { of_trait: false } => {
                format!("<{}>", tcx.type_of(p).instantiate_identity().skip_norm_wip())
            }
            DefKind::Impl { of_trait: true } => {
                tcx.def_path_str(tcx.impl_trait_ref(p).skip_binder().def_id)
            }
            _ => tcx.def_path_str(p),
        },
        None => String::new(),
    };
    format!("[{krate}] {owner} :: {name}")
}

fn std_linked(tcx: TyCtxt<'_>) -> bool {
    tcx.crates(()).iter().any(|&c| tcx.crate_name(c).as_str() == "std")
}

/// Every item `path` names, primitive-owner paths (`<[T]>::split_at_unchecked`)
/// included. Panics like [`resolve`] (in debug builds) when a non-optional
/// path names nothing, so contract paths are checked like checker paths.
pub fn debug_resolve_path(tcx: TyCtxt<'_>, path: &str) -> Vec<DefId> {
    let Some((owner, name)) = split_last(path) else {
        panic!("san::items: `{path}` is not a path");
    };
    if is_prim(owner) {
        debug_check_prim(tcx, owner, &[name]);
        return prim_items(tcx, owner.trim_start_matches('?'), &[name]);
    }
    resolve(tcx, path).to_vec()
}

/// Debug builds: a primitive-owner pattern (`<str>::get_unchecked`) is matched
/// structurally by [`Item::owner_is`], never through [`resolve`], so check
/// separately that some inherent impl of that primitive in std/alloc/core has
/// an item with one of `names` — a typo must fail the fixture suite, not
/// silently disable a branch. Panics like [`resolve`] does for `std::` paths.
fn debug_check_prim(tcx: TyCtxt<'_>, owner: &str, names: &[&str]) {
    if !cfg!(debug_assertions) || owner.starts_with('?') {
        return;
    }
    let key = format!("{owner}::{names:?}");
    if PRIM_CHECKED.with(|c| c.borrow().contains(&key)) {
        return;
    }
    // Only when std is linked: in a `no_std` crate without alloc, alloc's
    // slice/str methods are legitimately absent.
    if std_linked(tcx) {
        if prim_items(tcx, owner, names).is_empty() {
            panic!("san::items: no inherent item {names:?} on primitive `{owner}`");
        }
    }
    PRIM_CHECKED.with(|c| c.borrow_mut().insert(key));
}

/// Inherent items named one of `names` on the primitive `owner` (`<str>`,
/// `<*mut T>`, `<dyn std::any::Any>`, ...), from std/alloc/core.
fn prim_items(tcx: TyCtxt<'_>, owner: &str, names: &[&str]) -> Vec<DefId> {
    let Some(simp) = prim_simplified(tcx, owner) else { return Vec::new() };
    // `impl dyn Trait { .. }` in the trait's own crate is a coherent inherent
    // impl, keyed by the trait's DefId.
    let coherent = match simp {
        ty::fast_reject::SimplifiedType::Trait(d) => tcx.inherent_impls(d),
        _ => &[],
    };
    let mut out = Vec::new();
    for &imp in tcx.incoherent_impls(simp).iter().chain(coherent) {
        for &a in tcx.associated_item_def_ids(imp) {
            if tcx.opt_item_name(a).is_some_and(|n| names.contains(&n.as_str())) {
                out.push(a);
            }
        }
    }
    out
}

/// Debug aid (`SAN_DEBUG_PATHS=<patterns>`): what a pattern names, for both
/// module paths and primitive-owner paths. Never panics.
pub fn debug_resolve(tcx: TyCtxt<'_>, pattern: &str) -> Vec<DefId> {
    let pattern = pattern.trim_start_matches('?');
    match split_last(pattern) {
        Some((owner, name)) if is_prim(owner) => prim_items(tcx, owner, &[name]),
        _ => resolve(tcx, &format!("?{pattern}")).to_vec(),
    }
}

/// The `SimplifiedType` whose incoherent impls hold `owner`'s inherent items.
fn prim_simplified(
    tcx: TyCtxt<'_>,
    owner: &str,
) -> Option<ty::fast_reject::SimplifiedType> {
    use ty::fast_reject::SimplifiedType as S;
    use ty::{FloatTy, IntTy, Mutability, UintTy};
    if let Some(inner) = owner.strip_prefix("<dyn ").and_then(|p| p.strip_suffix('>')) {
        return resolve(tcx, inner).first().map(|&d| S::Trait(d));
    }
    if owner.starts_with("<[") && owner.ends_with("]>") {
        return Some(if owner.contains(';') { S::Array } else { S::Slice });
    }
    Some(match owner {
        RAW_CONST => S::Ptr(Mutability::Not),
        RAW_MUT => S::Ptr(Mutability::Mut),
        STR => S::Str,
        "<bool>" => S::Bool,
        "<char>" => S::Char,
        "<i8>" => S::Int(IntTy::I8),
        "<i16>" => S::Int(IntTy::I16),
        "<i32>" => S::Int(IntTy::I32),
        "<i64>" => S::Int(IntTy::I64),
        "<i128>" => S::Int(IntTy::I128),
        "<isize>" => S::Int(IntTy::Isize),
        "<u8>" => S::Uint(UintTy::U8),
        "<u16>" => S::Uint(UintTy::U16),
        "<u32>" => S::Uint(UintTy::U32),
        "<u64>" => S::Uint(UintTy::U64),
        "<u128>" => S::Uint(UintTy::U128),
        "<usize>" => S::Uint(UintTy::Usize),
        "<f16>" => S::Float(FloatTy::F16),
        "<f32>" => S::Float(FloatTy::F32),
        "<f64>" => S::Float(FloatTy::F64),
        "<f128>" => S::Float(FloatTy::F128),
        _ => return None,
    })
}
