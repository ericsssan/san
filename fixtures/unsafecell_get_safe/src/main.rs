//! Negative fixture: san must emit ZERO findings.
//! Interior mutability through Cell/RefCell/Mutex and UnsafeCell's safe
//! `get_mut`; no raw pointer from `UnsafeCell::get`.
use std::cell::{Cell, UnsafeCell};
use std::sync::Mutex;

fn main() {
    let mut cell = UnsafeCell::new(0i32);
    *cell.get_mut() = 42;
    let c = Cell::new(1u8);
    c.set(2);
    let m = Mutex::new(3u8);
    *m.lock().unwrap() += 1;
    println!("{} {} {}", cell.into_inner(), c.get(), m.into_inner().unwrap());
}
