//! Negative fixture: san must emit ZERO findings.
//! `CheckedCastFromInt::unchecked_cast_from` only where the value provably
//! fits in `Self`.
#![feature(integer_casts)]
use std::convert::CheckedCastFromInt;

fn guarded(x: u32) -> u8 {
    if x < 256 { unsafe { <u8 as CheckedCastFromInt<u32>>::unchecked_cast_from(x) } } else { 0 }
}

/// Widening: every u16 fits in a u64.
fn widening(x: u16) -> u64 {
    unsafe { <u64 as CheckedCastFromInt<u16>>::unchecked_cast_from(x) }
}

fn checked(x: u32) -> Option<u8> {
    <u8 as CheckedCastFromInt<u32>>::checked_cast_from(x)
}

fn main() {
    let n = std::env::args().count() as u32;
    println!("{} {} {:?}", guarded(n), widening(n as u16), checked(n));
}
