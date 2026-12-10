//! Negative fixture: san must emit ZERO findings.
//! Values copied through safe code (Copy, `from_ne_bytes`, `mem::take`), and
//! `ptr::read` from a reference to an initialised Copy value.
use std::ptr;

fn main() {
    let x: u64 = 0xDEAD_BEEF_CAFE_1234;
    let copy = x;
    let bytes = [0u8, 1, 2, 3];
    let v = u16::from_ne_bytes([bytes[0], bytes[1]]);
    let mut s = String::from("taken");
    let t = std::mem::take(&mut s);
    let r: u64 = unsafe { ptr::read(&x) };
    println!("{copy} {v} {t} {r}");
}
