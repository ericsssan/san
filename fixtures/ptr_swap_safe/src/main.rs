//! Negative fixture: san must emit ZERO findings.
//! Swaps through `mem::swap` and slice methods, and `ptr::swap` on two
//! distinct live locals.
fn main() {
    let mut a = 10u32;
    let mut b = 20u32;
    std::mem::swap(&mut a, &mut b);
    let mut arr = [1u32, 2, 3, 4];
    arr.swap(0, 2);
    let (l, r) = arr.split_at_mut(2);
    l.swap_with_slice(r);
    unsafe { std::ptr::swap(&raw mut a, &raw mut b) };
    println!("{a} {b} {arr:?}");
}
