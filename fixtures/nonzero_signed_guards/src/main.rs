//! A lower bound below zero does not exclude zero: every call here is a warning.
#![feature(core_intrinsics)]
#![allow(internal_features)]
use std::intrinsics::{ctlz_nonzero, cttz_nonzero};
use std::num::*;

fn ge_i8(n: i8) -> Option<NonZeroI8> {
    if n >= -5 { Some(unsafe { NonZeroI8::new_unchecked(n) }) } else { None }
}
fn le_i8(n: i8) -> Option<NonZeroI8> {
    if -5 <= n { Some(unsafe { NonZeroI8::new_unchecked(n) }) } else { None }
}
fn gt_i8(n: i8) -> Option<NonZeroI8> {
    if n > -5 { Some(unsafe { NonZeroI8::new_unchecked(n) }) } else { None }
}
fn lt_i8(n: i8) -> Option<NonZeroI8> {
    if -5 < n { Some(unsafe { NonZeroI8::new_unchecked(n) }) } else { None }
}

fn ge_i32(n: i32) -> Option<NonZeroI32> {
    if n >= -5 { Some(unsafe { NonZeroI32::new_unchecked(n) }) } else { None }
}
fn le_i32(n: i32) -> Option<NonZeroI32> {
    if -5 <= n { Some(unsafe { NonZeroI32::new_unchecked(n) }) } else { None }
}
fn gt_i32(n: i32) -> Option<NonZeroI32> {
    if n > -5 { Some(unsafe { NonZeroI32::new_unchecked(n) }) } else { None }
}
fn lt_i32(n: i32) -> Option<NonZeroI32> {
    if -5 < n { Some(unsafe { NonZeroI32::new_unchecked(n) }) } else { None }
}

fn ge_i64(n: i64) -> Option<NonZeroI64> {
    if n >= -5 { Some(unsafe { NonZeroI64::new_unchecked(n) }) } else { None }
}
fn le_i64(n: i64) -> Option<NonZeroI64> {
    if -5 <= n { Some(unsafe { NonZeroI64::new_unchecked(n) }) } else { None }
}
fn gt_i64(n: i64) -> Option<NonZeroI64> {
    if n > -5 { Some(unsafe { NonZeroI64::new_unchecked(n) }) } else { None }
}
fn lt_i64(n: i64) -> Option<NonZeroI64> {
    if -5 < n { Some(unsafe { NonZeroI64::new_unchecked(n) }) } else { None }
}

fn ge_i128(n: i128) -> Option<NonZeroI128> {
    if n >= -5 { Some(unsafe { NonZeroI128::new_unchecked(n) }) } else { None }
}
fn le_i128(n: i128) -> Option<NonZeroI128> {
    if -5 <= n { Some(unsafe { NonZeroI128::new_unchecked(n) }) } else { None }
}
fn gt_i128(n: i128) -> Option<NonZeroI128> {
    if n > -5 { Some(unsafe { NonZeroI128::new_unchecked(n) }) } else { None }
}
fn lt_i128(n: i128) -> Option<NonZeroI128> {
    if -5 < n { Some(unsafe { NonZeroI128::new_unchecked(n) }) } else { None }
}

fn ge_isize(n: isize) -> Option<NonZeroIsize> {
    if n >= -5 { Some(unsafe { NonZeroIsize::new_unchecked(n) }) } else { None }
}
fn le_isize(n: isize) -> Option<NonZeroIsize> {
    if -5 <= n { Some(unsafe { NonZeroIsize::new_unchecked(n) }) } else { None }
}
fn gt_isize(n: isize) -> Option<NonZeroIsize> {
    if n > -5 { Some(unsafe { NonZeroIsize::new_unchecked(n) }) } else { None }
}
fn lt_isize(n: isize) -> Option<NonZeroIsize> {
    if -5 < n { Some(unsafe { NonZeroIsize::new_unchecked(n) }) } else { None }
}

/// The guard returns early, so the bound comes from the comparison being false.
fn early_return_lt(n: i32) -> Option<NonZeroI32> {
    if n < -5 {
        return None;
    }
    Some(unsafe { NonZeroI32::new_unchecked(n) })
}
fn early_return_le(n: i32) -> Option<NonZeroI32> {
    if n <= -5 {
        return None;
    }
    Some(unsafe { NonZeroI32::new_unchecked(n) })
}

/// The constant is on the left, and zero is on the false side.
fn early_return_flipped_ge(n: i32) -> Option<NonZeroI32> {
    if -1 >= n {
        return None;
    }
    Some(unsafe { NonZeroI32::new_unchecked(n) })
}
fn early_return_flipped_gt(n: i32) -> Option<NonZeroI32> {
    if -1 > n {
        return None;
    }
    Some(unsafe { NonZeroI32::new_unchecked(n) })
}

fn at_least_zero(n: i32) -> Option<NonZeroI32> {
    if n >= 0 { Some(unsafe { NonZeroI32::new_unchecked(n) }) } else { None }
}
fn above_minus_one(n: i32) -> Option<NonZeroI32> {
    if n > -1 { Some(unsafe { NonZeroI32::new_unchecked(n) }) } else { None }
}

fn range_pattern(n: i32) -> Option<NonZeroI32> {
    match n {
        -5..=5 => Some(unsafe { NonZeroI32::new_unchecked(n) }),
        _ => None,
    }
}

fn leading_zeros(n: i32) -> u32 {
    if n >= -5 { unsafe { ctlz_nonzero(n) } } else { 0 }
}
fn trailing_zeros(n: i64) -> u32 {
    if -5 < n { unsafe { cttz_nonzero(n) } } else { 0 }
}

fn main() {
    println!("{:?} {:?} {:?} {:?}", ge_i8(1), le_i8(1), gt_i8(1), lt_i8(1));
    println!("{:?} {:?} {:?} {:?}", ge_i32(1), le_i32(1), gt_i32(1), lt_i32(1));
    println!("{:?} {:?} {:?} {:?}", ge_i64(1), le_i64(1), gt_i64(1), lt_i64(1));
    println!("{:?} {:?} {:?} {:?}", ge_i128(1), le_i128(1), gt_i128(1), lt_i128(1));
    println!("{:?} {:?} {:?} {:?}", ge_isize(1), le_isize(1), gt_isize(1), lt_isize(1));
    println!("{:?} {:?}", early_return_lt(1), early_return_le(1));
    println!("{:?} {:?}", early_return_flipped_ge(1), early_return_flipped_gt(1));
    println!("{:?} {:?} {:?}", at_least_zero(1), above_minus_one(1), range_pattern(1));
    println!("{} {}", leading_zeros(1), trailing_zeros(1));
}
