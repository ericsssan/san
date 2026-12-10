//! Negative fixture: san must emit ZERO findings.
//! Reference counts read and changed through the safe API (clone/drop,
//! strong_count/weak_count) instead of the raw increment/decrement functions.
use std::rc::Rc;
use std::sync::Arc;

fn main() {
    let arc = Arc::new(42i32);
    let extra = Arc::clone(&arc);
    println!("{}", Arc::strong_count(&arc));
    drop(extra);
    println!("{} {}", Arc::strong_count(&arc), Arc::weak_count(&arc));

    let rc = Rc::new(99i32);
    let extra = Rc::clone(&rc);
    println!("{}", Rc::strong_count(&rc));
    drop(extra);
    println!("{}", Rc::strong_count(&rc));
}
