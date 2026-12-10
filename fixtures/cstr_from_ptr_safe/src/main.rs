//! Negative fixture: san must emit ZERO findings.
//! Borrowing a CStr from an owned CString or a literal instead of a raw pointer.
use std::ffi::{CStr, CString};

fn main() {
    let cs = CString::new("hello").unwrap();
    let borrowed: &CStr = cs.as_c_str();
    let deref: &CStr = &cs;
    let lit: &CStr = c"lit";
    println!("{:?} {:?} {:?} {}", borrowed, deref, lit, borrowed.to_bytes().len());
}
