//! Negative fixture: san must emit ZERO findings.
//! C strings built with the checked constructors and C-string literals.
use std::ffi::CStr;

fn main() {
    let lit: &CStr = c"hello";
    let checked = CStr::from_bytes_with_nul(b"hello\0");
    let until = CStr::from_bytes_until_nul(b"hi\0junk");
    println!("{:?} {:?} {:?}", lit, checked, until);
}
