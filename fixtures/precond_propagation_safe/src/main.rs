//! Negative fixture: san must emit ZERO findings.
//! Helpers whose unchecked call depends on the argument, called only with
//! arguments that satisfy the precondition (literal, guarded, or masked).
use std::num::NonZeroU32;

fn make_nonzero(x: u32) -> NonZeroU32 {
    unsafe { NonZeroU32::new_unchecked(x) }
}

fn first(s: &[u32], i: usize) -> u32 {
    unsafe { *s.get_unchecked(i) }
}

fn main() {
    let n = std::env::args().count() as u32;
    let _ = make_nonzero(5);
    let _ = make_nonzero(n | 1);
    if n != 0 {
        let _ = make_nonzero(n);
    }
    let v = [1u32, 2, 3];
    let idx = std::env::args().count();
    if idx < v.len() {
        let _ = first(&v, idx);
    }
    match n {
        0 => {}
        _ => {
            let _ = make_nonzero(n);
        }
    }
}
