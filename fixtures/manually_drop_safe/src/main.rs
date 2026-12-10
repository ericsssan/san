//! Negative fixture: san must emit ZERO findings.
//! ManuallyDrop through its safe API (`into_inner`, deref), and a single
//! `ManuallyDrop::drop` on a value that is not used afterwards.
use std::mem::ManuallyDrop;

fn into_inner() -> String {
    let md = ManuallyDrop::new(String::from("hello"));
    println!("{}", md.len());
    ManuallyDrop::into_inner(md)
}

fn dropped_once() {
    let mut md = ManuallyDrop::new(vec![1u8, 2, 3]);
    md.push(4);
    unsafe { ManuallyDrop::drop(&mut md) };
}

fn main() {
    println!("{}", into_inner());
    dropped_once();
}
