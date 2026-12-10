//! Negative fixture: san must emit ZERO findings.
//! Atomics created safely: `new`, `from_mut` (nightly) and `get_mut`/`into_inner`.
#![feature(atomic_from_mut)]
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

fn main() {
    let a = AtomicU32::new(42);
    a.store(1, Ordering::Relaxed);

    let mut n: usize = 0;
    let b: &mut AtomicUsize = AtomicUsize::from_mut(&mut n);
    b.fetch_add(1, Ordering::SeqCst);

    let mut c = AtomicU32::new(5);
    *c.get_mut() += 1;
    println!("{} {} {}", a.load(Ordering::Relaxed), n, c.into_inner());
}
