//! Negative fixture: san must emit ZERO findings.
//! NonNull from references, `NonNull::new` with a None branch, and
//! `new_unchecked` on pointers that cannot be null (a reference, `as_mut_ptr`
//! of a Vec, `NonNull::dangling`).
use std::ptr::NonNull;

fn main() {
    let mut x: u32 = 7;
    let a = NonNull::from(&mut x);
    let b = NonNull::new(&raw mut x);
    let mut v = vec![1u8, 2, 3];
    let c: NonNull<u8> = unsafe { NonNull::new_unchecked(v.as_mut_ptr()) };
    let d: NonNull<u64> = NonNull::dangling();
    println!("{:?} {:?} {:?} {:?}", a, b.is_some(), c, d);
}
