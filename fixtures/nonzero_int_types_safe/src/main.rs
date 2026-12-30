//! Negative fixture: `NonZero::new_unchecked` on every integer type, with a
//! non-zero constant or a value guarded against zero. san must emit ZERO
//! findings.
use std::num::*;

fn u8_values(n: u8) -> Option<(NonZeroU8, NonZero<u8>)> {
    if n != 0 {
        Some(unsafe { (NonZeroU8::new_unchecked(n), NonZero::<u8>::new_unchecked(5)) })
    } else {
        None
    }
}

fn u16_values(n: u16) -> Option<(NonZeroU16, NonZero<u16>)> {
    if n != 0 {
        Some(unsafe { (NonZeroU16::new_unchecked(n), NonZero::<u16>::new_unchecked(5)) })
    } else {
        None
    }
}

fn u32_values(n: u32) -> Option<(NonZeroU32, NonZero<u32>)> {
    if n != 0 {
        Some(unsafe { (NonZeroU32::new_unchecked(n), NonZero::<u32>::new_unchecked(5)) })
    } else {
        None
    }
}

fn u64_values(n: u64) -> Option<(NonZeroU64, NonZero<u64>)> {
    if n != 0 {
        Some(unsafe { (NonZeroU64::new_unchecked(n), NonZero::<u64>::new_unchecked(5)) })
    } else {
        None
    }
}

fn u128_values(n: u128) -> Option<(NonZeroU128, NonZero<u128>)> {
    if n != 0 {
        Some(unsafe { (NonZeroU128::new_unchecked(n), NonZero::<u128>::new_unchecked(5)) })
    } else {
        None
    }
}

fn usize_values(n: usize) -> Option<(NonZeroUsize, NonZero<usize>)> {
    if n != 0 {
        Some(unsafe { (NonZeroUsize::new_unchecked(n), NonZero::<usize>::new_unchecked(5)) })
    } else {
        None
    }
}

fn i8_values(n: i8) -> Option<(NonZeroI8, NonZero<i8>)> {
    if n != 0 {
        Some(unsafe { (NonZeroI8::new_unchecked(n), NonZero::<i8>::new_unchecked(-1)) })
    } else {
        None
    }
}

fn i16_values(n: i16) -> Option<(NonZeroI16, NonZero<i16>)> {
    if n != 0 {
        Some(unsafe { (NonZeroI16::new_unchecked(n), NonZero::<i16>::new_unchecked(-1)) })
    } else {
        None
    }
}

fn i32_values(n: i32) -> Option<(NonZeroI32, NonZero<i32>)> {
    if n != 0 {
        Some(unsafe { (NonZeroI32::new_unchecked(n), NonZero::<i32>::new_unchecked(-1)) })
    } else {
        None
    }
}

fn i64_values(n: i64) -> Option<(NonZeroI64, NonZero<i64>)> {
    if n != 0 {
        Some(unsafe { (NonZeroI64::new_unchecked(n), NonZero::<i64>::new_unchecked(-1)) })
    } else {
        None
    }
}

fn i128_values(n: i128) -> Option<(NonZeroI128, NonZero<i128>)> {
    if n != 0 {
        Some(unsafe { (NonZeroI128::new_unchecked(n), NonZero::<i128>::new_unchecked(-1)) })
    } else {
        None
    }
}

fn isize_values(n: isize) -> Option<(NonZeroIsize, NonZero<isize>)> {
    if n != 0 {
        Some(unsafe { (NonZeroIsize::new_unchecked(n), NonZero::<isize>::new_unchecked(-1)) })
    } else {
        None
    }
}

fn u32_early_return(n: u32) -> Option<NonZeroU32> {
    if n == 0 {
        return None;
    }
    Some(unsafe { NonZeroU32::new_unchecked(n) })
}

fn u32_assert(n: u32) -> NonZero<u32> {
    assert!(n != 0);
    unsafe { NonZero::new_unchecked(n) }
}

fn u32_match(n: u32) -> Option<NonZeroU32> {
    match n != 0 {
        true => Some(unsafe { NonZeroU32::new_unchecked(n) }),
        false => None,
    }
}

fn i64_early_return(n: i64) -> Option<NonZeroI64> {
    if n == 0 {
        return None;
    }
    Some(unsafe { NonZeroI64::new_unchecked(n) })
}

fn i64_assert(n: i64) -> NonZero<i64> {
    assert!(n != 0);
    unsafe { NonZero::new_unchecked(n) }
}

fn i64_match(n: i64) -> Option<NonZeroI64> {
    match n != 0 {
        true => Some(unsafe { NonZeroI64::new_unchecked(n) }),
        false => None,
    }
}

fn usize_early_return(n: usize) -> Option<NonZeroUsize> {
    if n == 0 {
        return None;
    }
    Some(unsafe { NonZeroUsize::new_unchecked(n) })
}

fn usize_assert(n: usize) -> NonZero<usize> {
    assert!(n != 0);
    unsafe { NonZero::new_unchecked(n) }
}

fn usize_match(n: usize) -> Option<NonZeroUsize> {
    match n != 0 {
        true => Some(unsafe { NonZeroUsize::new_unchecked(n) }),
        false => None,
    }
}

fn match_range(n: u32) -> Option<NonZeroU32> {
    match n {
        1..=9 => Some(unsafe { NonZeroU32::new_unchecked(n) }),
        _ => None,
    }
}

fn main() {
    println!("{:?}", u8_values(1));
    println!("{:?}", u16_values(1));
    println!("{:?}", u32_values(1));
    println!("{:?}", u64_values(1));
    println!("{:?}", u128_values(1));
    println!("{:?}", usize_values(1));
    println!("{:?}", i8_values(1));
    println!("{:?}", i16_values(1));
    println!("{:?}", i32_values(1));
    println!("{:?}", i64_values(1));
    println!("{:?}", i128_values(1));
    println!("{:?}", isize_values(1));
    println!("{:?} {} {:?}", u32_early_return(1), u32_assert(1), u32_match(1));
    println!("{:?} {} {:?}", i64_early_return(1), i64_assert(1), i64_match(1));
    println!("{:?} {} {:?}", usize_early_return(1), usize_assert(1), usize_match(1));
    println!("{:?}", match_range(1));
}
