//! Negative fixture: san must emit ZERO findings.
//! Shared ownership without raw-pointer round trips: clones, downgrade/upgrade,
//! and `as_ptr`/`ptr_eq` for identity, which never reconstruct an Arc.
use std::rc::Rc;
use std::sync::{Arc, Weak};

fn main() {
    let a = Arc::new(42i32);
    let b = Arc::clone(&a);
    println!("{} {}", Arc::ptr_eq(&a, &b), Arc::as_ptr(&a) == Arc::as_ptr(&b));

    let w: Weak<i32> = Arc::downgrade(&a);
    println!("{:?}", w.upgrade());

    let r = Rc::new(String::from("x"));
    let r2 = Rc::clone(&r);
    println!("{} {}", Rc::strong_count(&r2), Rc::ptr_eq(&r, &r2));

    // Arc::into_inner / try_unwrap give the value back without raw pointers.
    drop(b);
    println!("{:?}", Arc::try_unwrap(a));
}
