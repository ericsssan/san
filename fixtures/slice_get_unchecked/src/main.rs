/// Bug: a non-empty slice only guarantees index 0; index 1 can be out of bounds.
fn second_if_nonempty(s: &[u32]) -> Option<u32> {
    if s.len() != 0 {
        Some(unsafe { *s.get_unchecked(1) })
    } else {
        None
    }
}

/// Bug: the non-empty proof is stale once the vector was cleared.
fn first_after_clear(v: &mut Vec<u32>) -> u32 {
    if !v.is_empty() {
        v.clear();
        unsafe { *v.get_unchecked(0) }
    } else {
        0
    }
}

/// Bug: a `len()` bound read before the vector was cleared is stale.
fn third_after_clear(v: &mut Vec<u32>) -> u32 {
    let n = v.len();
    if n >= 3 {
        v.clear();
        unsafe { *v.get_unchecked(2) }
    } else {
        0
    }
}

/// Bug: a closure capturing the vector mutably may empty it.
fn first_after_closure(v: &mut Vec<u32>) -> u32 {
    if !v.is_empty() {
        let mut empty_it = || v.clear();
        empty_it();
        unsafe { *v.get_unchecked(0) }
    } else {
        0
    }
}

struct Buf {
    data: [u32; 4],
    len: usize,
}

impl Buf {
    fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl std::ops::Deref for Buf {
    type Target = [u32];
    fn deref(&self) -> &[u32] {
        &self.data[..self.len]
    }
}

fn reset(len: &mut usize) {
    *len = 0;
}

/// Bug: a mutable borrow of the length field may empty the buffer (and a
/// user type's `is_empty` is not the std one, so it proves nothing anyway).
fn first_after_field_reset(s: &mut Buf) -> u32 {
    if !s.is_empty() {
        reset(&mut s.len);
        unsafe { *s.get_unchecked(0) }
    } else {
        0
    }
}

/// Bug: the vector was replaced after its length was read.
fn third_after_replace(v: &mut Vec<u32>) -> u32 {
    let n = v.len();
    *v = Vec::new();
    if n >= 3 { unsafe { *v.get_unchecked(2) } } else { 0 }
}

fn main() {
    let v = [10u32, 20, 30, 40, 50];

    // Bug: get_unchecked — index must be strictly < len; OOB is UB (no panic).
    let _elem: &u32 = unsafe { v.get_unchecked(2) };

    let mut buf = [0u8; 8];
    // Bug: get_unchecked_mut — index must be strictly < len.
    let slot: &mut u8 = unsafe { buf.get_unchecked_mut(5) };
    *slot = 0xFF;

    println!("{:?}", second_if_nonempty(&[7]));
    println!("{}", first_after_clear(&mut vec![1]));
    println!("{}", third_after_clear(&mut vec![1, 2, 3]));
    println!("{}", first_after_closure(&mut vec![1]));
    let mut b = Buf { data: [1; 4], len: 2 };
    println!("{}", first_after_field_reset(&mut b));
    println!("{}", third_after_replace(&mut vec![1, 2, 3]));
}
