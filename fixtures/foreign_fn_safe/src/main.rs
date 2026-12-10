//! Negative fixture: san must emit ZERO findings.
//! A foreign function declared `safe` in an `unsafe extern` block (Rust 2024):
//! the declaration takes the obligation, so the call needs no `unsafe`.
unsafe extern "C" {
    safe fn abs(x: i32) -> i32;
}

fn main() {
    println!("{}", abs(-42));
}
