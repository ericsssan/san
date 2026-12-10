//! Negative fixture: san must emit ZERO findings.
//! bitvec through the bounds-checked API (`set`, `replace`, `copy_within`,
//! `from_slice`, `BitIdx::new`).
use bitvec::index::BitIdx;
use bitvec::prelude::*;

fn main() {
    let idx = BitIdx::<u8>::new(5);
    let mut bv: BitVec<u8, Msb0> = bitvec![u8, Msb0; 0; 16];
    bv.set(2, true);
    let old = bv.replace(2, false);
    bv.copy_within(0..4, 8);
    let data = [0u8; 4];
    let bs: &BitSlice<u8, Msb0> = BitSlice::from_slice(&data);
    println!("{:?} {} {} {}", idx.is_ok(), old, bv.count_ones(), bs.len());
}
