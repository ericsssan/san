//! Negative fixture: san must emit ZERO findings.
//! Checked downcasts, and `downcast_unchecked` only behind an `is::<T>()` check.
#![feature(downcast_unchecked)]
use std::any::Any;
use std::rc::Rc;

fn checked(b: Box<dyn Any>, r: Rc<dyn Any>) {
    println!("{:?} {:?}", b.downcast::<u32>().ok(), r.downcast::<u64>().ok());
    let v: &dyn Any = &5i8;
    println!("{:?}", v.downcast_ref::<i8>());
}

fn guarded(b: Box<dyn Any>) -> Option<Box<u32>> {
    if b.is::<u32>() {
        Some(unsafe { b.downcast_unchecked::<u32>() })
    } else {
        None
    }
}

fn main() {
    checked(Box::new(1u32), Rc::new(2u64));
    println!("{:?}", guarded(Box::new(42u32)));
}
