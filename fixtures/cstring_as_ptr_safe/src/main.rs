//! Negative fixture: san must emit ZERO findings.
//! `as_ptr` on a CString that is bound to a variable and outlives the pointer.
use std::ffi::CString;

fn strlen(p: *const std::ffi::c_char) -> bool {
    !p.is_null()
}

fn main() {
    let owned = CString::new("hello").unwrap();
    let ptr = owned.as_ptr();
    println!("{}", strlen(ptr));
    drop(owned);
}
