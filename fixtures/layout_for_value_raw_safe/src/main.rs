//! Negative fixture: san must emit ZERO findings.
//! Layout and size from references (`for_value`, `size_of_val`), and the raw
//! variants on a pointer made from a live slice.
#![feature(layout_for_ptr)]
use std::alloc::Layout;
use std::mem;

fn main() {
    let v = vec![1u32, 2, 3];
    let slice: &[u32] = &v;
    let l = Layout::for_value(slice);
    println!("{} {} {}", l.size(), mem::size_of_val(slice), mem::align_of_val(slice));
    let fat: *const [u32] = slice;
    let raw = unsafe { Layout::for_value_raw(fat) };
    println!("{}", raw.size());
}
