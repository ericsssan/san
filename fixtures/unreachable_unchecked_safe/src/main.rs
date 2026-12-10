//! Negative fixture: san must emit ZERO findings.
//! Exhaustive matches with no catch-all, and `unreachable!` (which panics)
//! for impossible states.
fn classify(x: u8) -> &'static str {
    match x {
        0..=127 => "ascii",
        128..=255 => "high",
    }
}

fn parity(x: u32) -> &'static str {
    match x % 2 {
        0 => "even",
        1 => "odd",
        _ => unreachable!(),
    }
}

fn main() {
    println!("{} {}", classify(65), parity(3));
}
