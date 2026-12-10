//! Negative fixture: san must emit ZERO findings.
//! `Box::from_raw` only on the pointer from the matching `Box::into_raw`,
//! exactly once, and Box values passed by ownership otherwise.
pub fn round_trip() -> Box<i32> {
    let raw = Box::into_raw(Box::new(42));
    unsafe { Box::from_raw(raw) }
}

pub fn pass_owned(b: Box<String>) -> usize {
    b.len()
}
