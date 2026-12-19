//! Negative fixture: san must emit ZERO findings.
//! `<iN>::unchecked_cast::<T>` only where the value provably fits in `T`.
#![feature(integer_casts)]

/// Widening: every i8 fits in an i32 and in an i64.
fn widening(x: i8) -> (i32, i64) {
    unsafe { (x.unchecked_cast::<i32>(), x.unchecked_cast::<i64>()) }
}

/// Constants that fit.
fn constants() -> (i8, u8) {
    unsafe { ((-5i32).unchecked_cast::<i8>(), 7i64.unchecked_cast::<u8>()) }
}

fn checked(x: i32) -> Option<i8> {
    x.checked_cast::<i8>()
}

fn main() {
    let n = std::env::args().count() as i8;
    println!("{:?} {:?} {:?}", widening(n), constants(), checked(n as i32));
}

pub fn guarded_unsigned(x: i64) -> Option<u8> {
    if x >= 0 && x <= 255 {
        Some(unsafe { x.unchecked_cast::<u8>() })
    } else {
        None
    }
}

pub fn guarded_signed(x: i128) -> Option<i8> {
    if -129 >= x || 128 <= x {
        return None;
    }
    Some(unsafe { x.unchecked_cast::<i8>() })
}
