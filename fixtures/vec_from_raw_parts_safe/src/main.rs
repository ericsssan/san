//! Negative fixture: san must emit ZERO findings.
//! Vecs rebuilt from their own `into_raw_parts` (documented round trip), and
//! conversions through safe APIs.
#![feature(vec_into_raw_parts)]

fn round_trip() -> Vec<u32> {
    let v: Vec<u32> = vec![1, 2, 3, 4];
    let (ptr, len, cap) = v.into_raw_parts();
    unsafe { Vec::from_raw_parts(ptr, len, cap) }
}

fn main() {
    let boxed: Box<[u32]> = vec![5, 6, 7].into_boxed_slice();
    let back: Vec<u32> = boxed.into_vec();
    println!("{:?} {:?}", round_trip(), back);
}
