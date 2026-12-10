//! Negative fixture: san must emit ZERO findings.
//! UnsafePinned accessed only through its safe methods (`into_inner`,
//! `get_mut_pinned` is avoided; the pointer is obtained but not dereferenced).
#![feature(unsafe_pinned)]
use std::pin::UnsafePinned;

fn main() {
    let cell = UnsafePinned::new(42u32);
    let v = cell.into_inner();
    println!("{v}");
}
