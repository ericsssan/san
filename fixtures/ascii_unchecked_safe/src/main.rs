//! Negative fixture: san must emit ZERO findings.
//! ASCII conversions that are proven in range, plus the checked conversions.
#![feature(ascii_char)]
use std::ascii::Char;

/// The checked conversions return Option.
fn checked(b: u8, c: char, s: &str) {
    println!("{:?} {:?} {:?}", Char::from_u8(b), c.as_ascii(), s.as_ascii());
    println!("{:?}", Char::digit(5));
}

/// A literal below 128 is ASCII.
fn literal() -> Char {
    unsafe { Char::from_u8_unchecked(b'A') }
}

/// Masked to 7 bits: always ASCII.
fn masked(b: u8) -> Char {
    let v = b & 0x7F;
    unsafe { Char::from_u8_unchecked(v) }
}

/// Guarded by an explicit range check.
fn guarded(b: u8) -> Option<Char> {
    if b < 128 {
        Some(unsafe { Char::from_u8_unchecked(b) })
    } else {
        None
    }
}

fn main() {
    checked(65, 'Z', "hello");
    println!("{:?} {:?} {:?}", literal(), masked(200), guarded(10));
}
