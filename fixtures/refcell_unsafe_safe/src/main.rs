//! Negative fixture: san must emit ZERO findings.
//! RefCell through guarded borrows (`borrow`, `try_borrow`, `borrow_mut`)
//! whose lifetimes the runtime checks enforce.
use std::cell::RefCell;

fn main() {
    let rc = RefCell::new(42u32);
    *rc.borrow_mut() += 1;
    let v = *rc.borrow();
    let t = rc.try_borrow().map(|g| *g).ok();
    let inner = rc.into_inner();
    println!("{v} {:?} {inner}", t);
}
