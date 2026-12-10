//! `<uN>::unchecked_cast::<T>` (nightly `integer_casts`): UB unless the value
//! fits in `T`. Contract: `self in T::MIN..=T::MAX`.
#![feature(integer_casts)]

/// Bug: nothing bounds `x`; 300 does not fit in a u8.
fn unguarded(x: u32) -> u8 {
    unsafe { x.unchecked_cast::<u8>() }
}

/// Bug: off by one, 256 passes the guard and does not fit.
fn off_by_one(x: u32) -> u8 {
    if x <= 256 { unsafe { x.unchecked_cast::<u8>() } } else { 0 }
}

/// Bug: the guard bounds the wrong target type (u16, not u8).
fn wrong_target(x: u64) -> u8 {
    if x <= 0xFFFF { unsafe { x.unchecked_cast::<u8>() } } else { 0 }
}

/// Bug (provable): the constant 300 never fits in a u8.
fn constant() -> u8 {
    unsafe { 300u32.unchecked_cast::<u8>() }
}

fn main() {
    let n = std::env::args().count() as u32;
    println!("{} {} {} {}", unguarded(n), off_by_one(n), wrong_target(n as u64), constant());
}
