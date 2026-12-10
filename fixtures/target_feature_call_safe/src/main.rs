//! Negative fixture: san must emit ZERO findings.
//! A `#[target_feature]` function called from a function that enables the same
//! feature: since target_feature 1.1 that call is safe and needs no `unsafe`.
//! One body for both arches keeps line numbers stable.
#[cfg_attr(target_arch = "x86_64", target_feature(enable = "avx2"))]
#[cfg_attr(target_arch = "aarch64", target_feature(enable = "sve"))]
fn simd_sum(a: u32, b: u32) -> u32 {
    a.wrapping_add(b)
}

#[cfg_attr(target_arch = "x86_64", target_feature(enable = "avx2"))]
#[cfg_attr(target_arch = "aarch64", target_feature(enable = "sve"))]
fn caller(a: u32) -> u32 {
    simd_sum(a, 1)
}

fn main() {
    let f: unsafe fn(u32) -> u32 = caller;
    println!("{}", f as usize != 0);
}
