//! `NonZero::new_unchecked` on every integer type: an unknown value may be
//! zero, a constant 0 is.
#![feature(nonzero_internals)]
#![allow(internal_features)]
use std::num::*;

// Bug: unknown value, then a constant 0.
fn unknown_u8(n: u8) -> NonZeroU8 {
    unsafe { NonZeroU8::new_unchecked(n) }
}
fn zero_u8() -> NonZero<u8> {
    unsafe { NonZero::<u8>::new_unchecked(0) }
}

// Bug: unknown value, then a constant 0.
fn unknown_u16(n: u16) -> NonZeroU16 {
    unsafe { NonZeroU16::new_unchecked(n) }
}
fn zero_u16() -> NonZero<u16> {
    unsafe { NonZero::<u16>::new_unchecked(0) }
}

// Bug: unknown value, then a constant 0.
fn unknown_u32(n: u32) -> NonZeroU32 {
    unsafe { NonZeroU32::new_unchecked(n) }
}
fn zero_u32() -> NonZero<u32> {
    unsafe { NonZero::<u32>::new_unchecked(0) }
}

// Bug: unknown value, then a constant 0.
fn unknown_u64(n: u64) -> NonZeroU64 {
    unsafe { NonZeroU64::new_unchecked(n) }
}
fn zero_u64() -> NonZero<u64> {
    unsafe { NonZero::<u64>::new_unchecked(0) }
}

// Bug: unknown value, then a constant 0.
fn unknown_u128(n: u128) -> NonZeroU128 {
    unsafe { NonZeroU128::new_unchecked(n) }
}
fn zero_u128() -> NonZero<u128> {
    unsafe { NonZero::<u128>::new_unchecked(0) }
}

// Bug: unknown value, then a constant 0.
fn unknown_usize(n: usize) -> NonZeroUsize {
    unsafe { NonZeroUsize::new_unchecked(n) }
}
fn zero_usize() -> NonZero<usize> {
    unsafe { NonZero::<usize>::new_unchecked(0) }
}

// Bug: unknown value, then a constant 0.
fn unknown_i8(n: i8) -> NonZeroI8 {
    unsafe { NonZeroI8::new_unchecked(n) }
}
fn zero_i8() -> NonZero<i8> {
    unsafe { NonZero::<i8>::new_unchecked(0) }
}

// Bug: unknown value, then a constant 0.
fn unknown_i16(n: i16) -> NonZeroI16 {
    unsafe { NonZeroI16::new_unchecked(n) }
}
fn zero_i16() -> NonZero<i16> {
    unsafe { NonZero::<i16>::new_unchecked(0) }
}

// Bug: unknown value, then a constant 0.
fn unknown_i32(n: i32) -> NonZeroI32 {
    unsafe { NonZeroI32::new_unchecked(n) }
}
fn zero_i32() -> NonZero<i32> {
    unsafe { NonZero::<i32>::new_unchecked(0) }
}

// Bug: unknown value, then a constant 0.
fn unknown_i64(n: i64) -> NonZeroI64 {
    unsafe { NonZeroI64::new_unchecked(n) }
}
fn zero_i64() -> NonZero<i64> {
    unsafe { NonZero::<i64>::new_unchecked(0) }
}

// Bug: unknown value, then a constant 0.
fn unknown_i128(n: i128) -> NonZeroI128 {
    unsafe { NonZeroI128::new_unchecked(n) }
}
fn zero_i128() -> NonZero<i128> {
    unsafe { NonZero::<i128>::new_unchecked(0) }
}

// Bug: unknown value, then a constant 0.
fn unknown_isize(n: isize) -> NonZeroIsize {
    unsafe { NonZeroIsize::new_unchecked(n) }
}
fn zero_isize() -> NonZero<isize> {
    unsafe { NonZero::<isize>::new_unchecked(0) }
}

/// Bug: unknown value of a generic type.
fn unknown_generic<T: ZeroablePrimitive>(n: T) -> NonZero<T> {
    unsafe { NonZero::new_unchecked(n) }
}

/// Bug: a local set to 0.
fn zero_local() -> NonZeroU32 {
    let n = 0;
    unsafe { NonZeroU32::new_unchecked(n) }
}

/// Bug: the guard is on another value.
fn other_guarded(n: i32, m: i32) -> Option<NonZeroI32> {
    if m != 0 { Some(unsafe { NonZeroI32::new_unchecked(n) }) } else { None }
}

/// Bug: the call is on the zero side of the guard.
fn wrong_branch(n: usize) -> Option<NonZeroUsize> {
    if n == 0 { Some(unsafe { NonZeroUsize::new_unchecked(n) }) } else { None }
}

/// Bug: only one path to the call is guarded.
fn one_path(n: u64, check: bool) -> NonZeroU64 {
    if check {
        assert!(n != 0);
    }
    unsafe { NonZeroU64::new_unchecked(n) }
}

fn main() {
    println!("{} {:?}", unknown_u8(1), zero_u8 as fn() -> NonZero<u8>);
    println!("{} {:?}", unknown_u16(1), zero_u16 as fn() -> NonZero<u16>);
    println!("{} {:?}", unknown_u32(1), zero_u32 as fn() -> NonZero<u32>);
    println!("{} {:?}", unknown_u64(1), zero_u64 as fn() -> NonZero<u64>);
    println!("{} {:?}", unknown_u128(1), zero_u128 as fn() -> NonZero<u128>);
    println!("{} {:?}", unknown_usize(1), zero_usize as fn() -> NonZero<usize>);
    println!("{} {:?}", unknown_i8(1), zero_i8 as fn() -> NonZero<i8>);
    println!("{} {:?}", unknown_i16(1), zero_i16 as fn() -> NonZero<i16>);
    println!("{} {:?}", unknown_i32(1), zero_i32 as fn() -> NonZero<i32>);
    println!("{} {:?}", unknown_i64(1), zero_i64 as fn() -> NonZero<i64>);
    println!("{} {:?}", unknown_i128(1), zero_i128 as fn() -> NonZero<i128>);
    println!("{} {:?}", unknown_isize(1), zero_isize as fn() -> NonZero<isize>);
    println!("{} {:?}", unknown_generic(1u8), zero_local as fn() -> NonZeroU32);
    println!("{:?} {:?} {}", other_guarded(1, 1), wrong_branch(1), one_path(1, true));
}
