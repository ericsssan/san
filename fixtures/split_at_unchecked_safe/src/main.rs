//! Negative fixture: san must emit ZERO findings.
//! Checked splits, and `split_at_unchecked` with mid proven ≤ len.
fn split_guarded(data: &[u8], mid: usize) -> (&[u8], &[u8]) {
    if mid <= data.len() {
        unsafe { data.split_at_unchecked(mid) }
    } else {
        (data, &[])
    }
}

fn main() {
    let data: Vec<u8> = vec![1, 2, 3, 4];
    let (l, r) = data.split_at(2);
    let checked = data.split_at_checked(9);
    let mut data2 = vec![10u8, 20, 30, 40];
    let (lm, rm) = data2.split_at_mut(2);
    lm[0] = rm[0];
    println!("{} {} {:?} {:?}", l.len(), r.len(), checked, split_guarded(&data, 3));
}
