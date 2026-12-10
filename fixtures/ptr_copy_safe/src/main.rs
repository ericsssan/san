//! Negative fixture: san must emit ZERO findings.
//! Copies through safe slice methods, and `copy_nonoverlapping` between two
//! distinct arrays with the length of the source.
use std::ptr;

fn main() {
    let src = [1u32, 2, 3, 4, 5];
    let mut dst = [0u32; 5];
    dst.copy_from_slice(&src);
    dst.copy_within(0..3, 1);
    let mut other = [0u32; 5];
    other.clone_from_slice(&dst);
    let mut out = [0u32; 5];
    unsafe { ptr::copy_nonoverlapping(src.as_ptr(), out.as_mut_ptr(), src.len()) };
    println!("{:?} {:?} {:?}", dst, other, out);
}
