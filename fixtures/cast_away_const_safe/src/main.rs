//! Negative fixture: san must emit ZERO findings.
//! `*const T` → `*mut T` casts where the pointee really is mutable: the pointer
//! came from a `&mut`, so writing through it is sound. Interior mutability
//! through Cell needs no cast at all.
use std::cell::Cell;

fn from_mut_origin() -> u32 {
    let mut x = 5u32;
    let p: *const u32 = &mut x as *mut u32 as *const u32;
    let q = p as *mut u32;
    unsafe { *q = 6 };
    x
}

fn via_cell(c: &Cell<u32>) {
    c.set(c.get() + 1);
}

fn main() {
    let c = Cell::new(1);
    via_cell(&c);
    println!("{} {}", from_mut_origin(), c.get());
}
