//! Negative fixture: san must emit ZERO findings.
//! NonNull created from live references and read back while the referent is
//! alive and not otherwise borrowed.
use std::ptr::NonNull;

fn main() {
    let mut x: i32 = 42;
    let mut nn: NonNull<i32> = NonNull::from(&mut x);
    let r_mut: &mut i32 = unsafe { nn.as_mut() };
    *r_mut = 99;
    let r: &i32 = unsafe { nn.as_ref() };
    println!("{r} {}", nn.as_ptr().is_aligned());
}
