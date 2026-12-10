//! Negative fixture: san must emit ZERO findings.
//! C strings from byte vectors through the checked constructors.
use std::ffi::CString;

fn main() {
    let a = CString::new(vec![b'h', b'i']);
    let b = CString::from_vec_with_nul(vec![b'o', b'k', 0]);
    let c = CString::new("text");
    println!("{:?} {:?} {:?}", a, b, c);
}
