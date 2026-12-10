//! Negative fixture: san must emit ZERO findings.
//! Portable code and runtime feature detection; no `std::arch` intrinsic call.
//! The detection macros expand to safe std calls. Both arches' detection sits
//! on one line so the reported line is the same on x86_64 and aarch64.
fn sum(data: &[i32]) -> i32 {
    data.iter().sum()
}

#[rustfmt::skip]
fn detected() -> bool {
    #[cfg(target_arch = "x86_64")] let has = std::arch::is_x86_feature_detected!("avx2"); #[cfg(target_arch = "aarch64")] let has = std::arch::is_aarch64_feature_detected!("sve");
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    let has = false;
    has
}

fn main() {
    println!("{} {}", detected(), sum(&[1, 2, 3, 4]));
}
