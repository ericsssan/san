/// Bug: `a <= 2 && b <= 2` bounds nothing for signed values: a = -1,
/// b = -55296 gives 0xD800, a surrogate.
fn from_signed_product(a: i32, b: i32) -> char {
    if a <= 2 && b <= 2 {
        unsafe { char::from_u32_unchecked((a * b) as u32) }
    } else {
        ' '
    }
}

fn main() {
    // Bug: char::from_u32_unchecked — value must be a valid Unicode scalar.
    let _c: char = unsafe { char::from_u32_unchecked(0x41) }; // 'A' — ok, but unsafe

    // Bug: surrogate value — UB.
    let _bad: char = unsafe { char::from_u32_unchecked(0xD800) };

    println!("{}", from_signed_product(2, 2));
}
