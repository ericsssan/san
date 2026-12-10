//! Negative fixture: san must emit ZERO findings.
//! Stepping through the checked Step methods and ranges, and
//! `forward_unchecked` by 1 from a value proven below MAX.
#![feature(step_trait)]
use std::iter::Step;

fn next_guarded(x: i32) -> Option<i32> {
    if x < i32::MAX {
        Some(unsafe { <i32 as Step>::forward_unchecked(x, 1) })
    } else {
        None
    }
}

fn main() {
    let a = <i32 as Step>::forward_checked(i32::MAX - 1, 1);
    let b = <i32 as Step>::backward_checked(i32::MIN, 1);
    let sum: i32 = (0..10).step_by(2).sum();
    println!("{:?} {:?} {} {:?}", a, b, sum, next_guarded(5));
}
