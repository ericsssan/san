//! Negative fixture: san must emit ZERO findings.
//! Checked `swap`, and `swap_unchecked` with indices proven in bounds.
#![feature(slice_swap_unchecked)]
fn swap_guarded(v: &mut [u32], a: usize, b: usize) {
    if a < v.len() && b < v.len() {
        unsafe { v.swap_unchecked(a, b) };
    }
}

fn main() {
    let mut v = [10u32, 20, 30, 40];
    v.swap(0, 3);
    swap_guarded(&mut v, 1, 2);
    println!("{:?}", v);
}
