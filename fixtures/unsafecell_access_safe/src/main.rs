//! Negative fixture: san must emit ZERO findings.
//! UnsafeCell through its safe methods (`get_mut` on a unique borrow,
//! `into_inner`), and Cell/RefCell for shared mutation.
use std::cell::{Cell, RefCell, UnsafeCell};

fn main() {
    let mut cell = UnsafeCell::new(42i32);
    *cell.get_mut() += 1;
    let v = cell.into_inner();
    let c = Cell::new(1);
    c.replace(2);
    let r = RefCell::new(3);
    r.replace(4);
    println!("{v} {} {}", c.get(), r.into_inner());
}
