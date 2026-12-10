//! Negative fixture: san must emit ZERO findings.
//! Pointer arithmetic with the safe wrapping variants, slice iteration instead
//! of manual offsets, and `add` by an index proven in bounds.
fn wrapping(v: &[i32]) -> bool {
    let base = v.as_ptr();
    let p = base.wrapping_add(3).wrapping_sub(1);
    p != base
}

fn in_bounds(v: &[i32], i: usize) -> Option<i32> {
    if i < v.len() {
        let p = unsafe { v.as_ptr().add(i) };
        Some(unsafe { p.read() })
    } else {
        None
    }
}

fn main() {
    let v = [1i32, 2, 3, 4, 5];
    let sum: i32 = v.iter().sum();
    let range = v.as_ptr_range();
    println!("{} {} {:?} {}", wrapping(&v), sum, in_bounds(&v, 2), range.start < range.end);
}
