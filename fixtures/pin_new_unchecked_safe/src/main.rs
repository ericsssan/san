//! Negative fixture: san must emit ZERO findings.
//! Pinning through the safe constructors (`Pin::new` for Unpin, `Box::pin`,
//! `pin!`) and safe projections for Unpin data.
use std::pin::{pin, Pin};

fn main() {
    let mut x: i32 = 5;
    let mut p: Pin<&mut i32> = Pin::new(&mut x);
    *p.as_mut() += 1;
    let inner: &mut i32 = Pin::into_inner(p);
    *inner += 1;
    let boxed: Pin<Box<String>> = Box::pin(String::from("pinned"));
    let stack = pin!(7u8);
    println!("{x} {} {}", boxed.len(), *stack);
}
