//! `CheckedCastFromInt::unchecked_cast_from` (nightly `integer_casts`): UB
//! unless the value fits in `Self`. Contract: `value in Self::MIN..=Self::MAX`.
#![feature(integer_casts)]
use std::convert::CheckedCastFromInt;

/// Bug: nothing bounds `x`; 1000 does not fit in a u8.
fn unguarded(x: u32) -> u8 {
    unsafe { <u8 as CheckedCastFromInt<u32>>::unchecked_cast_from(x) }
}

/// Bug: generic over the target, nothing bounds `x`.
fn generic<T: CheckedCastFromInt<u64>>(x: u64) -> T {
    unsafe { T::unchecked_cast_from(x) }
}

/// Bug (provable): 70000 never fits in a u16.
fn constant() -> u16 {
    unsafe { <u16 as CheckedCastFromInt<u32>>::unchecked_cast_from(70_000) }
}

fn main() {
    let n = std::env::args().count() as u32;
    println!("{} {} {}", unguarded(n), generic::<u8>(n as u64), constant());
}
