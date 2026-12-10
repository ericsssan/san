//! Negative fixture: san must emit ZERO findings.
//! Safe use of the Allocator API: `allocate`/`allocate_zeroed` are safe methods,
//! and memory is managed through Box/Vec in the custom allocator rather than
//! through the unsafe grow/shrink/deallocate calls.
#![feature(allocator_api)]
use std::alloc::{Allocator, Global, Layout};

fn main() {
    let layout = Layout::new::<u64>();
    // allocate / allocate_zeroed are safe; failure is a Result.
    let block = Global.allocate(layout);
    let zeroed = Global.allocate_zeroed(layout);
    println!("{} {}", block.is_ok(), zeroed.is_ok());

    // Box and Vec in an explicit allocator do the unsafe bookkeeping themselves.
    let b = Box::new_in(7u64, Global);
    let mut v: Vec<u32, Global> = Vec::new_in(Global);
    v.push(1);
    v.extend_from_slice(&[2, 3, 4]);
    v.shrink_to_fit();
    println!("{} {:?}", b, v);
}
