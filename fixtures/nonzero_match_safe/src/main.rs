//! Negative fixture: arms of a `match` on an integer that zero cannot reach.
//! san must emit ZERO findings.
#![feature(core_intrinsics)]
#![allow(internal_features)]
use std::intrinsics::ctlz_nonzero;
use std::num::*;

fn other_arm_i8(n: i8) -> Option<NonZeroI8> {
    match n {
        0 => None,
        _ => Some(unsafe { NonZeroI8::new_unchecked(n) }),
    }
}

fn other_arm_i32(n: i32) -> Option<NonZeroI32> {
    match n {
        0 => None,
        _ => Some(unsafe { NonZeroI32::new_unchecked(n) }),
    }
}

fn other_arm_i64(n: i64) -> Option<NonZeroI64> {
    match n {
        0 => None,
        _ => Some(unsafe { NonZeroI64::new_unchecked(n) }),
    }
}

fn other_arm_i128(n: i128) -> Option<NonZeroI128> {
    match n {
        0 => None,
        _ => Some(unsafe { NonZeroI128::new_unchecked(n) }),
    }
}

fn other_arm_isize(n: isize) -> Option<NonZeroIsize> {
    match n {
        0 => None,
        _ => Some(unsafe { NonZeroIsize::new_unchecked(n) }),
    }
}

fn other_arm_u8(n: u8) -> Option<NonZeroU8> {
    match n {
        0 => None,
        _ => Some(unsafe { NonZeroU8::new_unchecked(n) }),
    }
}

fn other_arm_u32(n: u32) -> Option<NonZeroU32> {
    match n {
        0 => None,
        _ => Some(unsafe { NonZeroU32::new_unchecked(n) }),
    }
}

fn other_arm_u64(n: u64) -> Option<NonZeroU64> {
    match n {
        0 => None,
        _ => Some(unsafe { NonZeroU64::new_unchecked(n) }),
    }
}

fn other_arm_u128(n: u128) -> Option<NonZeroU128> {
    match n {
        0 => None,
        _ => Some(unsafe { NonZeroU128::new_unchecked(n) }),
    }
}

fn other_arm_usize(n: usize) -> Option<NonZeroUsize> {
    match n {
        0 => None,
        _ => Some(unsafe { NonZeroUsize::new_unchecked(n) }),
    }
}

fn more_arms(n: u32) -> Option<NonZeroU32> {
    match n {
        0 => None,
        1 => Some(NonZeroU32::MAX),
        _ => Some(unsafe { NonZeroU32::new_unchecked(n) }),
    }
}

fn value_arm(n: i32) -> Option<NonZeroI32> {
    match n {
        0 => None,
        -3 => Some(unsafe { NonZeroI32::new_unchecked(n) }),
        _ => None,
    }
}

fn value_arm_without_zero_arm(n: u32) -> Option<NonZeroU32> {
    match n {
        5 | 6 => Some(unsafe { NonZeroU32::new_unchecked(n) }),
        _ => None,
    }
}

fn binding_arm(n: u64) -> Option<NonZeroU64> {
    match n {
        0 => None,
        m => Some(unsafe { NonZeroU64::new_unchecked(m) }),
    }
}

fn leading_zeros(n: u32) -> u32 {
    match n {
        0 => 32,
        _ => unsafe { ctlz_nonzero(n) },
    }
}

fn first(s: &[u8]) -> Option<u8> {
    match s.len() {
        0 => None,
        _ => Some(unsafe { *s.get_unchecked(0) }),
    }
}

fn main() {
    println!("{:?}", other_arm_i8(1));
    println!("{:?}", other_arm_i32(1));
    println!("{:?}", other_arm_i64(1));
    println!("{:?}", other_arm_i128(1));
    println!("{:?}", other_arm_isize(1));
    println!("{:?}", other_arm_u8(1));
    println!("{:?}", other_arm_u32(1));
    println!("{:?}", other_arm_u64(1));
    println!("{:?}", other_arm_u128(1));
    println!("{:?}", other_arm_usize(1));
    println!("{:?} {:?}", more_arms(2), value_arm(-3));
    println!("{:?} {:?}", value_arm_without_zero_arm(5), binding_arm(1));
    println!("{} {:?}", leading_zeros(1), first(b"a"));
}
