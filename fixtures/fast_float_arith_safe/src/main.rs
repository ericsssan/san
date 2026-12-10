//! Negative fixture: san must emit ZERO findings.
//! Ordinary and algebraic (safe, nightly) float arithmetic, and a fast-math
//! intrinsic on constant finite operands whose result is finite.
#![feature(core_intrinsics, float_algebraic)]
#![allow(internal_features)]
use std::intrinsics::fadd_fast;

fn main() {
    let a: f64 = 1.0;
    let b: f64 = 2.0;
    let plain = a + b * a - b / 2.0 % 1.5;
    let alg = a.algebraic_add(b).algebraic_mul(b);
    let fast = unsafe { fadd_fast(1.0f64, 2.0f64) };
    println!("{plain} {alg} {fast}");
}
