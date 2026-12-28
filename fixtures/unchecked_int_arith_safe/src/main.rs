//! Negative fixture: san must emit ZERO findings.
//! Integer arithmetic through checked/wrapping/saturating methods, and
//! `unchecked_*` on operands proven not to overflow.
fn add_small(a: u8, b: u8) -> u32 {
    // Both widened from u8: the sum is at most 510.
    unsafe { (a as u32).unchecked_add(b as u32) }
}

fn sub_guarded(a: u32, b: u32) -> u32 {
    if a >= b { unsafe { a.unchecked_sub(b) } } else { 0 }
}

fn main() {
    let a: u32 = 100;
    let b: u32 = 200;
    println!("{:?} {} {} {}", a.checked_add(b), a.wrapping_mul(b), a.saturating_sub(b), a << 2);
    println!("{} {}", add_small(200, 100), sub_guarded(b, a));
    println!("{:?}", shift_masked(1, -1, b));
}

fn shift_masked(wide: u128, pointer_sized: isize, amount: u32) -> (u128, isize) {
    let wide_amount = amount & 127;
    let pointer_amount = amount & 15;
    // Each mask bounds the amount below the operand's width on every target.
    unsafe {
        (
            wide.unchecked_shl(wide_amount),
            pointer_sized.unchecked_shr(pointer_amount),
        )
    }
}
