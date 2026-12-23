fn main() {
    let data: Vec<u8> = vec![1, 2, 3, 4];

    // Bug: split_at_unchecked — if mid > len, the second slice extends past
    // the end of the allocation, causing an out-of-bounds access.
    let mid = 2;
    let (left, right) = unsafe { data.split_at_unchecked(mid) };
    println!("left={}, right={}", left.len(), right.len());

    let mut data2: Vec<u8> = vec![10, 20, 30, 40];
    // Bug: split_at_mut_unchecked — same bounds requirement.
    let (lm, rm) = unsafe { data2.split_at_mut_unchecked(mid) };
    println!("lm={}, rm={}", lm.len(), rm.len());
}

/// Bug: the guard bounds `mid` by the length of `w`, not of `v`; with
/// v = [1] and w = [1, 2, 3], mid = 3 passes and splits `v` out of bounds.
pub fn cross_slice(v: &[u8], w: &[u8], mid: usize) -> usize {
    if mid <= w.len() {
        let (a, b) = unsafe { v.split_at_unchecked(mid) };
        a.len() + b.len()
    } else {
        0
    }
}

/// Bug: `clear()` empties `v` after the guard, so the view is shorter than `mid`.
pub fn cleared_before_view(v: &mut Vec<u8>, mid: usize) -> usize {
    if mid <= v.len() {
        v.clear();
        let s = v.as_slice();
        let (a, b) = unsafe { s.split_at_unchecked(mid) };
        return a.len() + b.len();
    }
    0
}

/// Bug: the view is of `w`, the guard is on `v`.
pub fn view_of_other_vec(v: &Vec<u8>, w: &Vec<u8>, mid: usize) -> usize {
    if mid <= v.len() {
        let s = w.as_slice();
        let (a, b) = unsafe { s.split_at_unchecked(mid) };
        return a.len() + b.len();
    }
    0
}

pub struct Window {
    all: Vec<u8>,
    shown: Vec<u8>,
}

impl Window {
    pub fn len(&self) -> usize {
        self.all.len()
    }
    pub fn as_slice(&self) -> &[u8] {
        &self.shown
    }
}

/// Bug: this `as_slice()` returns fewer elements than `len()` reports.
pub fn user_as_slice(w: &Window, mid: usize) -> usize {
    if mid <= w.len() {
        let s = w.as_slice();
        let (a, b) = unsafe { s.split_at_unchecked(mid) };
        return a.len() + b.len();
    }
    0
}
