//! Negative fixture: san must emit ZERO findings.
//! OsStr/OsString built from str/String (always valid), and round-tripping the
//! encoded bytes of an existing OsStr, the documented safe use.
use std::ffi::{OsStr, OsString};

fn main() {
    let a: &OsStr = OsStr::new("hello.txt");
    let b: OsString = OsString::from(String::from("path/to/file"));
    let bytes = a.as_encoded_bytes();
    let back: &OsStr = unsafe { OsStr::from_encoded_bytes_unchecked(bytes) };
    println!("{:?} {:?} {:?}", a, b, back);
}
