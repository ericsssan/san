//! Negative fixture: san must emit ZERO findings.
//! `<uN>::unchecked_cast::<T>` only where the value provably fits in `T`.
#![feature(integer_casts)]

fn guarded(x: u32) -> u8 {
    if x <= 255 { unsafe { x.unchecked_cast::<u8>() } } else { u8::MAX }
}

fn guarded_strict(x: u64) -> u16 {
    if x < 0x1_0000 { unsafe { x.unchecked_cast::<u16>() } } else { u16::MAX }
}

/// Widening: every u8 fits in a u32 and in an i16.
fn widening(b: u8) -> (u32, i16) {
    unsafe { (b.unchecked_cast::<u32>(), b.unchecked_cast::<i16>()) }
}

/// Every `u128` fits in a `u128`, even though the evaluator clamps
/// `u128::MAX` to `i128::MAX`.
fn same_width(x: u128) -> u128 {
    unsafe { x.unchecked_cast::<u128>() }
}

fn constant() -> u8 {
    unsafe { 200u32.unchecked_cast::<u8>() }
}

fn checked(x: u32) -> Option<u8> {
    x.checked_cast::<u8>()
}

fn main() {
    let n = std::env::args().count() as u32;
    println!("{} {} {:?} {} {:?} {}", guarded(n), guarded_strict(n as u64), widening(n as u8), constant(), checked(n), same_width(n as u128));
}
