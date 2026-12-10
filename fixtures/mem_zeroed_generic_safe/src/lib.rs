//! Negative fixture: san must emit ZERO findings.
//! `mem::zeroed` only for concrete types for which all-zero is valid, and
//! `Default` for generic slots.
use std::mem;

pub struct Slot<T> {
    pub value: T,
}

impl<T: Default> Slot<T> {
    pub fn empty() -> Self {
        Slot { value: T::default() }
    }
}

pub fn zeroed_usize() -> usize {
    unsafe { mem::zeroed() }
}

#[repr(C)]
pub struct Header {
    pub magic: u32,
    pub len: u64,
}

pub fn zeroed_header() -> Header {
    unsafe { mem::zeroed() }
}

pub fn zeroed_option_ref() -> Option<&'static u8> {
    unsafe { mem::zeroed() }
}
