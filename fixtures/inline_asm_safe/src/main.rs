//! Negative fixture: san must emit ZERO findings.
//! Portable replacements for common inline-asm uses (spin hint, optimisation
//! barrier, fences), and an `asm!("nop")` with no operands or side effects.
use std::sync::atomic::{compiler_fence, fence, Ordering};

fn main() {
    std::hint::spin_loop();
    let x = std::hint::black_box(3u64) + 4;
    compiler_fence(Ordering::SeqCst);
    fence(Ordering::SeqCst);
    unsafe { std::arch::asm!("nop") };
    println!("{x}");
}
