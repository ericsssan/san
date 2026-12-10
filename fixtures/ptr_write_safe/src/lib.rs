//! Negative fixture: san must emit ZERO findings.
//! Writes through references and safe slice methods, and `ptr::write` into a
//! MaybeUninit slot (no old value to leak).
use std::mem::MaybeUninit;

pub fn write_le(buf: &mut [u8; 4], val: u32) {
    *buf = val.to_le_bytes();
}

pub fn replace(slot: &mut String, new_val: String) -> String {
    std::mem::replace(slot, new_val)
}

pub fn fill(b: &mut [u8]) {
    b.fill(0);
}

pub fn init(slot: &mut MaybeUninit<String>, v: String) {
    unsafe { std::ptr::write(slot.as_mut_ptr(), v) }
}
