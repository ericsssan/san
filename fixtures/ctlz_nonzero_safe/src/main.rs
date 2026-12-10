//! Negative fixture: san must emit ZERO findings.
//! Leading/trailing zero counts via the safe methods, and the `_nonzero`
//! intrinsics only on values proven nonzero.
#![feature(core_intrinsics)]
#![allow(internal_features)]
use std::intrinsics::{ctlz_nonzero, cttz_nonzero};
use std::num::NonZeroU32;

fn safe_methods(x: u32, y: u64) -> u32 {
    x.leading_zeros() + y.trailing_zeros()
}

fn guarded(x: u32) -> u32 {
    if x != 0 { unsafe { ctlz_nonzero(x) } } else { 32 }
}

fn or_one(x: u64) -> u32 {
    let v = x | 1;
    unsafe { cttz_nonzero(v) }
}

fn nonzero_type(n: NonZeroU32) -> u32 {
    n.leading_zeros() + n.trailing_zeros()
}

fn main() {
    let x = std::env::args().count() as u32;
    println!("{} {} {} {}", safe_methods(x, 8), guarded(x), or_one(8), nonzero_type(NonZeroU32::MIN));
}
