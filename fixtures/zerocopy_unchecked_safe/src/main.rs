//! Negative fixture: san must emit ZERO findings.
//! Unaligned values through the safe copy-in/copy-out API.
use zerocopy::Unalign;

fn main() {
    let mut u = Unalign::new(42u32);
    u.set(43);
    let v = u.get();
    let inner = u.into_inner();
    println!("{v} {inner}");
}
