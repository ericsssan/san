//! Negative fixture: san must emit ZERO findings.
//! Checked assertions, and `assert_unchecked` restating a condition the code
//! has just established.
fn checked(x: u32) {
    assert!(x < 100);
    debug_assert!(x > 0);
}

fn restated(x: u32) -> u32 {
    if x > 0 {
        unsafe { std::hint::assert_unchecked(x > 0) };
        100 / x
    } else {
        0
    }
}

fn restated_flag(flag: bool) -> u32 {
    if flag {
        unsafe { std::hint::assert_unchecked(flag) };
        1
    } else {
        0
    }
}

fn main() {
    checked(5);
    println!("{}", restated_flag(true));
    println!("{}", restated(5));
}
