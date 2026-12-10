//! Negative fixture: san must emit ZERO findings.
//! Variable arguments passed as a slice (the safe Rust equivalent of a C
//! variadic), and a C-variadic declaration that is never read.
fn sum_integers(args: &[i32]) -> i32 {
    args.iter().fold(0i32, |a, &b| a.wrapping_add(b))
}

fn main() {
    println!("{}", sum_integers(&[1, 2, 3]));
}
