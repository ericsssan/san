//! Negative fixture: san must emit ZERO findings.
//! Values released through `drop`, `into_boxed_slice`/`Box::leak` avoided, and
//! `mem::take`/`mem::replace`/`mem::swap` moving values without forgetting them.
use std::mem;

fn main() {
    let s = String::from("owned string");
    let len = s.len();
    drop(s);

    let mut v = vec![1u32, 2, 3];
    let taken = mem::take(&mut v);
    let old = mem::replace(&mut v, vec![9]);
    let mut w = vec![7u32];
    mem::swap(&mut v, &mut w);
    println!("{len} {:?} {:?} {:?} {:?}", taken, old, v, w);
}
