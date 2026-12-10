//! Negative fixture: san must emit ZERO findings.
//! `CString::from_raw` only on a pointer from `CString::into_raw`, once.
use std::ffi::CString;

fn round_trip() -> CString {
    let original = CString::new("hello").unwrap();
    let raw = original.into_raw();
    unsafe { CString::from_raw(raw) }
}

fn main() {
    println!("{:?}", round_trip());
}
