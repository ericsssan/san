//! Negative fixture: san must emit ZERO findings.
//! Strings rebuilt from their own `into_raw_parts` (the documented round trip),
//! and string construction through safe conversions.
#![feature(vec_into_raw_parts)]

fn round_trip() -> String {
    let original = String::from("hello, world");
    let (ptr, len, cap) = original.into_raw_parts();
    unsafe { String::from_raw_parts(ptr, len, cap) }
}

fn main() {
    let from_vec = String::from_utf8(b"abc".to_vec()).unwrap();
    let from_chars: String = ['x', 'y'].iter().collect();
    println!("{} {} {}", round_trip(), from_vec, from_chars);
}
