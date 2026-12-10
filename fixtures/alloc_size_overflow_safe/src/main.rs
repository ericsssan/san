//! Negative fixture: san must emit ZERO findings.
//! Allocation sizes whose arithmetic cannot exceed isize::MAX.
use std::alloc::Layout;

/// Checked multiplication and the checked Layout constructor.
fn checked_size(n: usize) -> Option<Layout> {
    let size = n.checked_mul(8)?;
    Layout::from_size_align(size, 8).ok()
}

/// `Layout::array` does the overflow check itself.
fn array_layout(n: usize) -> Option<Layout> {
    Layout::array::<u64>(n).ok()
}

/// n ≤ 255 (u8 widened), so n * 8 ≤ 2040: no overflow possible.
fn small_bounded(n: u8) -> Layout {
    let size = (n as usize) * 8;
    unsafe { Layout::from_size_align_unchecked(size, 8) }
}

fn main() {
    println!("{:?}", checked_size(10));
    println!("{:?}", array_layout(10));
    println!("{:?}", small_bounded(200));
}
