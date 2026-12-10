//! Negative fixture: san must emit ZERO findings.
//! Portable SIMD through the bounds-checked APIs (`gather_or`,
//! `scatter`, `load_or`, `Mask::set`/`test`, `from_int`).
#![feature(portable_simd)]
use std::simd::prelude::*;
use std::simd::Mask;

fn main() {
    let data = [10i32, 20, 30, 40];
    let indices = Simd::<usize, 4>::from_array([0, 2, 1, 7]);
    let gathered = i32x4::gather_or(&data, indices, i32x4::splat(0));
    let mut target = [0i32; 4];
    i32x4::from_array([1, 2, 3, 4]).scatter(&mut target, indices);
    let mut m = Mask::<i32, 4>::splat(false);
    m.set(3, true);
    let loaded = i32x4::load_or_default(&data[..3]);
    println!("{:?} {:?} {} {:?}", gathered, target, m.test(3), loaded);
}
