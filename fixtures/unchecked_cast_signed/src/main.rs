//! `<iN>::unchecked_cast::<T>` (nightly `integer_casts`): UB unless the value
//! fits in `T`. Contract: `self in T::MIN..=T::MAX`.
#![feature(integer_casts)]

/// Bug: nothing bounds `x`; -200 does not fit in an i8.
fn unguarded(x: i32) -> i8 {
    unsafe { x.unchecked_cast::<i8>() }
}

/// Bug: a negative value never fits in an unsigned type.
fn negative(x: i64) -> u32 {
    unsafe { x.unchecked_cast::<u32>() }
}

/// Bug (provable): the constant -1 does not fit in a u8.
fn constant() -> u8 {
    unsafe { (-1i32).unchecked_cast::<u8>() }
}

fn main() {
    let n = std::env::args().count() as i32;
    println!("{} {} {}", unguarded(n), negative(n as i64), constant());
}

pub fn upper_only(x: i64) -> Option<u8> {
    if x <= 255 {
        return Some(unsafe { x.unchecked_cast::<u8>() });
    }
    None
}

pub fn lower_only(x: i64) -> Option<u8> {
    if x >= 0 {
        return Some(unsafe { x.unchecked_cast::<u8>() });
    }
    None
}

pub fn out_of_range(x: i64) -> Option<u8> {
    if x >= 256 && x <= 300 {
        return Some(unsafe { x.unchecked_cast::<u8>() });
    }
    None
}

pub fn bypassed_guard(x: i64, bypass: bool) -> Option<u8> {
    if bypass || (x >= 0 && x <= 255) {
        return Some(unsafe { x.unchecked_cast::<u8>() });
    }
    None
}

pub fn stale_comparison(mut x: i64, replacement: i64) -> Option<u8> {
    let fits_lower = x >= 0;
    x = replacement;
    if fits_lower && x <= 255 {
        return Some(unsafe { x.unchecked_cast::<u8>() });
    }
    None
}

pub fn mutated_after_guard(mut x: i64, mutate: fn(&mut i64)) -> Option<u8> {
    if x >= 0 && x <= 255 {
        mutate(&mut x);
        return Some(unsafe { x.unchecked_cast::<u8>() });
    }
    None
}
