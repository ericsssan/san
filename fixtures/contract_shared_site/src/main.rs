#![feature(slice_split_at_unchecked, str_split_at_unchecked)]
// One macro_rules! call site, two contracts of the same rule: the guarded
// `str` call still has an unchecked UTF-8 boundary, which the finding for the
// unguarded `[u8]` call does not name.
macro_rules! split {
    ($s:expr, $mid:expr) => {
        unsafe { $s.split_at_unchecked($mid) }
    };
}

fn guarded_str(s: &str, mid: usize) -> usize {
    if mid <= s.len() { split!(s, mid).0.len() } else { 0 }
}

fn unguarded_bytes(s: &[u8], mid: usize) -> usize {
    split!(s, mid).0.len()
}

// Both calls unguarded: each contract has its own finding, and the `str` one
// names the UTF-8 boundary.
macro_rules! split_either {
    ($s:expr, $mid:expr) => {
        unsafe { $s.split_at_unchecked($mid) }
    };
}

fn either_bytes(s: &[u8], mid: usize) -> usize {
    split_either!(s, mid).0.len()
}

fn either_str(s: &str, mid: usize) -> usize {
    split_either!(s, mid).0.len()
}

fn main() {
    let mid = std::env::args().count();
    println!("{} {}", guarded_str("hello", mid), unguarded_bytes(b"hello", mid));
    println!("{} {}", either_bytes(b"hello", mid), either_str("hello", mid));
}
