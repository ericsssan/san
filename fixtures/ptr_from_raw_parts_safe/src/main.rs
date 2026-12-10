//! Negative fixture: san must emit ZERO findings.
//! Metadata and data pointer split and re-joined from the same live fat
//! pointer (the documented round trip), plus slices built with
//! `slice_from_raw_parts`' safe pointer form.
#![feature(ptr_metadata)]
use std::ptr;

trait Greet {
    fn hello(&self) -> &'static str;
}

struct Foo;

impl Greet for Foo {
    fn hello(&self) -> &'static str {
        "hello"
    }
}

fn main() {
    let foo = Foo;
    let fat: *const dyn Greet = &foo as &dyn Greet;
    let (data, meta) = fat.to_raw_parts();
    let rejoined: *const dyn Greet = ptr::from_raw_parts(data, meta);
    let arr = [1u32, 2, 3];
    let slice: *const [u32] = ptr::slice_from_raw_parts(arr.as_ptr(), arr.len());
    println!("{} {}", rejoined == fat, slice.len());
    println!("{}", foo.hello());
}
