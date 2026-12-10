//! Negative fixture: san must emit ZERO findings.
//! The unsafe_fn_call backstop must stay quiet on safe calls (including safe
//! fns with `unchecked`-like names) and on unsafe calls that a specific checker
//! examined and proved safe.
use std::num::NonZeroU32;

fn get_unchecked_like(v: &[u32]) -> u32 {
    v.first().copied().unwrap_or(0)
}

fn first_if_nonempty(s: &[u32]) -> Option<u32> {
    if !s.is_empty() { Some(unsafe { *s.get_unchecked(0) }) } else { None }
}

fn main() {
    let nz = unsafe { NonZeroU32::new_unchecked(7) };
    let v = [3u32, 4];
    println!("{} {} {:?}", nz, get_unchecked_like(&v), first_if_nonempty(&v));
}
