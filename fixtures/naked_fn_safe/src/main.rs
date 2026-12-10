//! Negative fixture: san must emit ZERO findings.
//! Ordinary `extern "C"` functions with compiler-generated prologues; `#[inline]`
//! and `#[cold]` attributes that are not `#[unsafe(naked)]`.
extern "C" fn add(a: i32, b: i32) -> i32 {
    a.wrapping_add(b)
}

#[inline(never)]
#[cold]
fn slow_path(x: u64) -> u64 {
    x * 3
}

fn main() {
    println!("{} {}", add(1, 2), slow_path(4));
}
