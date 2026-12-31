//! Negative fixture: guards that exclude zero, on signed and unsigned values.
//! san must emit ZERO findings.
#![feature(core_intrinsics)]
#![allow(internal_features)]
use std::intrinsics::ctlz_nonzero;
use std::num::*;

fn ge_i8(n: i8) -> Option<NonZeroI8> {
    if n >= 1 { Some(unsafe { NonZeroI8::new_unchecked(n) }) } else { None }
}
fn le_i8(n: i8) -> Option<NonZeroI8> {
    if 1 <= n { Some(unsafe { NonZeroI8::new_unchecked(n) }) } else { None }
}
fn gt_i8(n: i8) -> Option<NonZeroI8> {
    if n > 0 { Some(unsafe { NonZeroI8::new_unchecked(n) }) } else { None }
}
fn lt_i8(n: i8) -> Option<NonZeroI8> {
    if 0 < n { Some(unsafe { NonZeroI8::new_unchecked(n) }) } else { None }
}
fn ne_i8(n: i8) -> Option<NonZeroI8> {
    if n != 0 { Some(unsafe { NonZeroI8::new_unchecked(n) }) } else { None }
}

fn ge_i32(n: i32) -> Option<NonZeroI32> {
    if n >= 1 { Some(unsafe { NonZeroI32::new_unchecked(n) }) } else { None }
}
fn le_i32(n: i32) -> Option<NonZeroI32> {
    if 1 <= n { Some(unsafe { NonZeroI32::new_unchecked(n) }) } else { None }
}
fn gt_i32(n: i32) -> Option<NonZeroI32> {
    if n > 0 { Some(unsafe { NonZeroI32::new_unchecked(n) }) } else { None }
}
fn lt_i32(n: i32) -> Option<NonZeroI32> {
    if 0 < n { Some(unsafe { NonZeroI32::new_unchecked(n) }) } else { None }
}
fn ne_i32(n: i32) -> Option<NonZeroI32> {
    if n != 0 { Some(unsafe { NonZeroI32::new_unchecked(n) }) } else { None }
}

fn ge_i64(n: i64) -> Option<NonZeroI64> {
    if n >= 1 { Some(unsafe { NonZeroI64::new_unchecked(n) }) } else { None }
}
fn le_i64(n: i64) -> Option<NonZeroI64> {
    if 1 <= n { Some(unsafe { NonZeroI64::new_unchecked(n) }) } else { None }
}
fn gt_i64(n: i64) -> Option<NonZeroI64> {
    if n > 0 { Some(unsafe { NonZeroI64::new_unchecked(n) }) } else { None }
}
fn lt_i64(n: i64) -> Option<NonZeroI64> {
    if 0 < n { Some(unsafe { NonZeroI64::new_unchecked(n) }) } else { None }
}
fn ne_i64(n: i64) -> Option<NonZeroI64> {
    if n != 0 { Some(unsafe { NonZeroI64::new_unchecked(n) }) } else { None }
}

fn ge_i128(n: i128) -> Option<NonZeroI128> {
    if n >= 1 { Some(unsafe { NonZeroI128::new_unchecked(n) }) } else { None }
}
fn le_i128(n: i128) -> Option<NonZeroI128> {
    if 1 <= n { Some(unsafe { NonZeroI128::new_unchecked(n) }) } else { None }
}
fn gt_i128(n: i128) -> Option<NonZeroI128> {
    if n > 0 { Some(unsafe { NonZeroI128::new_unchecked(n) }) } else { None }
}
fn lt_i128(n: i128) -> Option<NonZeroI128> {
    if 0 < n { Some(unsafe { NonZeroI128::new_unchecked(n) }) } else { None }
}
fn ne_i128(n: i128) -> Option<NonZeroI128> {
    if n != 0 { Some(unsafe { NonZeroI128::new_unchecked(n) }) } else { None }
}

fn ge_isize(n: isize) -> Option<NonZeroIsize> {
    if n >= 1 { Some(unsafe { NonZeroIsize::new_unchecked(n) }) } else { None }
}
fn le_isize(n: isize) -> Option<NonZeroIsize> {
    if 1 <= n { Some(unsafe { NonZeroIsize::new_unchecked(n) }) } else { None }
}
fn gt_isize(n: isize) -> Option<NonZeroIsize> {
    if n > 0 { Some(unsafe { NonZeroIsize::new_unchecked(n) }) } else { None }
}
fn lt_isize(n: isize) -> Option<NonZeroIsize> {
    if 0 < n { Some(unsafe { NonZeroIsize::new_unchecked(n) }) } else { None }
}
fn ne_isize(n: isize) -> Option<NonZeroIsize> {
    if n != 0 { Some(unsafe { NonZeroIsize::new_unchecked(n) }) } else { None }
}

fn ge_u8(n: u8) -> Option<NonZeroU8> {
    if n >= 1 { Some(unsafe { NonZeroU8::new_unchecked(n) }) } else { None }
}
fn le_u8(n: u8) -> Option<NonZeroU8> {
    if 1 <= n { Some(unsafe { NonZeroU8::new_unchecked(n) }) } else { None }
}
fn gt_u8(n: u8) -> Option<NonZeroU8> {
    if n > 0 { Some(unsafe { NonZeroU8::new_unchecked(n) }) } else { None }
}
fn lt_u8(n: u8) -> Option<NonZeroU8> {
    if 0 < n { Some(unsafe { NonZeroU8::new_unchecked(n) }) } else { None }
}
fn ne_u8(n: u8) -> Option<NonZeroU8> {
    if n != 0 { Some(unsafe { NonZeroU8::new_unchecked(n) }) } else { None }
}

fn ge_u32(n: u32) -> Option<NonZeroU32> {
    if n >= 1 { Some(unsafe { NonZeroU32::new_unchecked(n) }) } else { None }
}
fn le_u32(n: u32) -> Option<NonZeroU32> {
    if 1 <= n { Some(unsafe { NonZeroU32::new_unchecked(n) }) } else { None }
}
fn gt_u32(n: u32) -> Option<NonZeroU32> {
    if n > 0 { Some(unsafe { NonZeroU32::new_unchecked(n) }) } else { None }
}
fn lt_u32(n: u32) -> Option<NonZeroU32> {
    if 0 < n { Some(unsafe { NonZeroU32::new_unchecked(n) }) } else { None }
}
fn ne_u32(n: u32) -> Option<NonZeroU32> {
    if n != 0 { Some(unsafe { NonZeroU32::new_unchecked(n) }) } else { None }
}

fn ge_u64(n: u64) -> Option<NonZeroU64> {
    if n >= 1 { Some(unsafe { NonZeroU64::new_unchecked(n) }) } else { None }
}
fn le_u64(n: u64) -> Option<NonZeroU64> {
    if 1 <= n { Some(unsafe { NonZeroU64::new_unchecked(n) }) } else { None }
}
fn gt_u64(n: u64) -> Option<NonZeroU64> {
    if n > 0 { Some(unsafe { NonZeroU64::new_unchecked(n) }) } else { None }
}
fn lt_u64(n: u64) -> Option<NonZeroU64> {
    if 0 < n { Some(unsafe { NonZeroU64::new_unchecked(n) }) } else { None }
}
fn ne_u64(n: u64) -> Option<NonZeroU64> {
    if n != 0 { Some(unsafe { NonZeroU64::new_unchecked(n) }) } else { None }
}

fn ge_u128(n: u128) -> Option<NonZeroU128> {
    if n >= 1 { Some(unsafe { NonZeroU128::new_unchecked(n) }) } else { None }
}
fn le_u128(n: u128) -> Option<NonZeroU128> {
    if 1 <= n { Some(unsafe { NonZeroU128::new_unchecked(n) }) } else { None }
}
fn gt_u128(n: u128) -> Option<NonZeroU128> {
    if n > 0 { Some(unsafe { NonZeroU128::new_unchecked(n) }) } else { None }
}
fn lt_u128(n: u128) -> Option<NonZeroU128> {
    if 0 < n { Some(unsafe { NonZeroU128::new_unchecked(n) }) } else { None }
}
fn ne_u128(n: u128) -> Option<NonZeroU128> {
    if n != 0 { Some(unsafe { NonZeroU128::new_unchecked(n) }) } else { None }
}

fn ge_usize(n: usize) -> Option<NonZeroUsize> {
    if n >= 1 { Some(unsafe { NonZeroUsize::new_unchecked(n) }) } else { None }
}
fn le_usize(n: usize) -> Option<NonZeroUsize> {
    if 1 <= n { Some(unsafe { NonZeroUsize::new_unchecked(n) }) } else { None }
}
fn gt_usize(n: usize) -> Option<NonZeroUsize> {
    if n > 0 { Some(unsafe { NonZeroUsize::new_unchecked(n) }) } else { None }
}
fn lt_usize(n: usize) -> Option<NonZeroUsize> {
    if 0 < n { Some(unsafe { NonZeroUsize::new_unchecked(n) }) } else { None }
}
fn ne_usize(n: usize) -> Option<NonZeroUsize> {
    if n != 0 { Some(unsafe { NonZeroUsize::new_unchecked(n) }) } else { None }
}

fn early_return_lt(n: i32) -> Option<NonZeroI32> {
    if n < 1 {
        return None;
    }
    Some(unsafe { NonZeroI32::new_unchecked(n) })
}
fn early_return_le(n: i32) -> Option<NonZeroI32> {
    if n <= 0 {
        return None;
    }
    Some(unsafe { NonZeroI32::new_unchecked(n) })
}

/// The high bit is not a sign here.
fn high_bit(n: u32) -> Option<NonZeroU32> {
    if n >= 0xFFFF_FFFB { Some(unsafe { NonZeroU32::new_unchecked(n) }) } else { None }
}

/// OR with a negative constant sets bits.
fn negative_mask(n: i32) -> NonZeroI32 {
    let v = n | -8;
    unsafe { NonZeroI32::new_unchecked(v) }
}

fn leading_zeros(n: i32) -> u32 {
    if n >= 1 { unsafe { ctlz_nonzero(n) } } else { 0 }
}

/// Zero is above the range.
fn below_zero(n: i32) -> Option<NonZeroI32> {
    if n >= -5 && n <= -1 { Some(unsafe { NonZeroI32::new_unchecked(n) }) } else { None }
}
fn below_zero_arm(n: i32) -> Option<NonZeroI32> {
    match n {
        -5..=-1 => Some(unsafe { NonZeroI32::new_unchecked(n) }),
        _ => None,
    }
}

fn main() {
    println!("{:?} {:?} {:?} {:?} {:?}", ge_i8(1), le_i8(1), gt_i8(1), lt_i8(1), ne_i8(1));
    println!("{:?} {:?} {:?} {:?} {:?}", ge_i32(1), le_i32(1), gt_i32(1), lt_i32(1), ne_i32(1));
    println!("{:?} {:?} {:?} {:?} {:?}", ge_i64(1), le_i64(1), gt_i64(1), lt_i64(1), ne_i64(1));
    println!("{:?} {:?} {:?} {:?} {:?}", ge_i128(1), le_i128(1), gt_i128(1), lt_i128(1), ne_i128(1));
    println!("{:?} {:?} {:?} {:?} {:?}", ge_isize(1), le_isize(1), gt_isize(1), lt_isize(1), ne_isize(1));
    println!("{:?} {:?} {:?} {:?} {:?}", ge_u8(1), le_u8(1), gt_u8(1), lt_u8(1), ne_u8(1));
    println!("{:?} {:?} {:?} {:?} {:?}", ge_u32(1), le_u32(1), gt_u32(1), lt_u32(1), ne_u32(1));
    println!("{:?} {:?} {:?} {:?} {:?}", ge_u64(1), le_u64(1), gt_u64(1), lt_u64(1), ne_u64(1));
    println!("{:?} {:?} {:?} {:?} {:?}", ge_u128(1), le_u128(1), gt_u128(1), lt_u128(1), ne_u128(1));
    println!("{:?} {:?} {:?} {:?} {:?}", ge_usize(1), le_usize(1), gt_usize(1), lt_usize(1), ne_usize(1));
    println!("{:?} {:?}", early_return_lt(1), early_return_le(1));
    println!("{:?} {} {}", high_bit(1), negative_mask(1), leading_zeros(1));
    println!("{:?} {:?}", below_zero(-1), below_zero_arm(-1));
}
