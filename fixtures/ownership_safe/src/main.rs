//! Negative fixture: san must emit ZERO findings.
//! Raw ownership handed out and taken back exactly once on every path, so
//! nothing is freed twice and nothing leaks.
use std::alloc::{alloc, dealloc, Layout};

fn box_pair(cond: bool) -> u32 {
    let raw = Box::into_raw(Box::new(5u32));
    let b = unsafe { Box::from_raw(raw) };
    if cond { *b + 1 } else { *b }
}

fn alloc_pair() -> bool {
    let layout = Layout::new::<u64>();
    let p = unsafe { alloc(layout) };
    let ok = !p.is_null();
    if ok {
        unsafe { dealloc(p, layout) };
    }
    ok
}

fn main() {
    println!("{} {}", box_pair(true), alloc_pair());
}
