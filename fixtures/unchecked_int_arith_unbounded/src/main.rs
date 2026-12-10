// u32::unchecked_add / unchecked_mul on operands with no known bound: the
// overflow precondition cannot be discharged, so unchecked_int_arith fires.

#[inline(never)]
fn sum(a: u32, b: u32) -> u32 {
    // Bug: a + b can overflow u32, which is UB here.
    unsafe { a.unchecked_add(b) }
}

#[inline(never)]
fn product(a: u32, b: u32) -> u32 {
    // Bug: a * b can overflow u32, which is UB here.
    unsafe { a.unchecked_mul(b) }
}

fn main() {
    let args: Vec<u32> = std::env::args().skip(1).filter_map(|s| s.parse().ok()).collect();
    let a = args.first().copied().unwrap_or(1);
    let b = args.get(1).copied().unwrap_or(2);
    println!("{} {}", sum(a, b), product(a, b));
}
