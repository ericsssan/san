//! Negative fixture: san must emit ZERO findings.
//! A Shared pointer dereferenced only while the guard it was loaded under is
//! still pinned.
use crossbeam_epoch::{self as epoch, Atomic};
use std::sync::atomic::Ordering;

fn main() {
    let a: Atomic<u32> = Atomic::new(42u32);
    let guard = epoch::pin();
    let shared = a.load(Ordering::Acquire, &guard);
    if let Some(v) = unsafe { shared.as_ref() } {
        println!("{v}");
    }
    drop(guard);
}
