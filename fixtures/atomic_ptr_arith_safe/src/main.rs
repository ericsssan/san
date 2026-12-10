//! Negative fixture: san must emit ZERO findings.
//! AtomicPtr used for publication only (load/store/swap/compare_exchange):
//! no pointer arithmetic through the atomic.
use std::sync::atomic::{AtomicPtr, Ordering};

fn main() {
    let mut data = [1u32, 2, 3, 4];
    let ap = AtomicPtr::new(data.as_mut_ptr());
    let p = ap.load(Ordering::Acquire);
    ap.store(p, Ordering::Release);
    let old = ap.swap(std::ptr::null_mut(), Ordering::AcqRel);
    let _ = ap.compare_exchange(std::ptr::null_mut(), old, Ordering::AcqRel, Ordering::Acquire);
    println!("{}", ap.load(Ordering::Relaxed).is_null());
}
