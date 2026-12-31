//! Arms of a `match` on an integer that zero can reach: every call is a warning.
use std::num::*;

fn zero_arm(n: u32) -> Option<NonZeroU32> {
    match n {
        0 => Some(unsafe { NonZeroU32::new_unchecked(n) }),
        _ => None,
    }
}

fn no_zero_arm(n: i32) -> Option<NonZeroI32> {
    match n {
        1 => None,
        _ => Some(unsafe { NonZeroI32::new_unchecked(n) }),
    }
}

fn shared_arm(n: u32) -> Option<NonZeroU32> {
    match n {
        0 | 1 => Some(unsafe { NonZeroU32::new_unchecked(n) }),
        _ => None,
    }
}

/// Zero has an arm of its own, but reaches the call after the match.
fn after_match(n: u64) -> NonZeroU64 {
    match n {
        0 => println!("zero"),
        _ => println!("other"),
    }
    unsafe { NonZeroU64::new_unchecked(n) }
}

fn other_matched(n: u32, m: u32) -> Option<NonZeroU32> {
    match m {
        0 => None,
        _ => Some(unsafe { NonZeroU32::new_unchecked(n) }),
    }
}

fn main() {
    println!("{:?} {:?} {:?}", zero_arm(1), no_zero_arm(2), shared_arm(1));
    println!("{} {:?}", after_match(1), other_matched(1, 1));
}
