//! Negative fixture: san must emit ZERO findings.
//! crossbeam-epoch through its safe surface: the guard-scoped `load`, the
//! null check via `as_ref` on a pinned guard's shared pointer is avoided, and
//! values are read through safe wrappers (Owned derefs, compare_exchange).
use crossbeam_epoch::{self as epoch, Atomic, Owned};
use std::sync::atomic::Ordering;

fn main() {
    let a: Atomic<u32> = Atomic::null();
    let guard = &epoch::pin();
    let shared = a.load(Ordering::Acquire, guard);
    println!("{}", shared.is_null());

    let owned = Owned::new(42u32);
    println!("{}", *owned);
    let res = a.compare_exchange(shared, owned, Ordering::AcqRel, Ordering::Acquire, guard);
    println!("{}", res.is_ok());
    guard.flush();
}
