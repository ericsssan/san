//! Negative fixture: san must emit ZERO findings.
//! Re-slicing through safe indexing, and `from_raw_parts` over a pointer and
//! length taken from the same live slice.
pub fn halves(buf: &mut [u8]) -> (&mut [u8], &mut [u8]) {
    let mid = buf.len() / 2;
    buf.split_at_mut(mid)
}

pub fn same_slice(buf: &[u32]) -> &[u32] {
    unsafe { std::slice::from_raw_parts(buf.as_ptr(), buf.len()) }
}

pub fn prefix(buf: &[u32], n: usize) -> &[u32] {
    &buf[..n.min(buf.len())]
}

pub fn as_str(bytes: &[u8]) -> Option<&str> {
    std::str::from_utf8(bytes).ok()
}
